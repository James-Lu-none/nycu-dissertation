/*
 * Metadata adapter for source-to-sink chops over upstream DG.
 *
 * DG owns pointer analysis, MemorySSA data dependence, control dependence,
 * the interprocedural dependence graph, and both graph walks.  This adapter
 * only resolves TargetGraph instruction metadata, invokes DG's public
 * WalkAndMark core, intersects the two upstream slice projections, and
 * exports evidence.  It deliberately does not implement dependence edges or
 * a custom reachability algorithm.
 */
#include "dg/Slicing.h"
#include "dg/llvm/LLVMDependenceGraph.h"
#include "dg/llvm/LLVMDependenceGraphBuilder.h"

#include "llvm/IR/Function.h"
#include "llvm/IR/Instruction.h"
#include "llvm/IR/Metadata.h"
#include "llvm/IR/Module.h"
#include "llvm/IRReader/IRReader.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/Signals.h"
#include "llvm/Support/SourceMgr.h"
#include "llvm/Support/raw_ostream.h"

#include <algorithm>
#include <cerrno>
#include <cstdlib>
#include <iterator>
#include <map>
#include <memory>
#include <set>
#include <sstream>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace {
const char *const MetadataKey = "target_graph.inst_id";
const char *const DGCommit = "dc3615d03fedfce62f37604b45d22e31c9d7e557";

struct Args {
    std::string input;
    std::string output;
    std::string target;
    std::string sources;
    std::string entry = "main";
    size_t maxOutputInstructions = 100000;
};

bool parsePositive(const std::string &value, size_t &out) {
    if (value.empty() || value[0] == '-') return false;
    errno = 0;
    char *end = nullptr;
    const unsigned long long parsed = std::strtoull(value.c_str(), &end, 10);
    if (errno || !end || *end != '\0' || parsed == 0) return false;
    out = static_cast<size_t>(parsed);
    return static_cast<unsigned long long>(out) == parsed;
}

bool parseArgs(int argc, char **argv, Args &args) {
    for (int i = 1; i < argc; i += 2) {
        if (i + 1 >= argc) return false;
        const std::string key(argv[i]);
        const std::string value(argv[i + 1]);
        if (key == "--input") args.input = value;
        else if (key == "--output") args.output = value;
        else if (key == "--target-inst") args.target = value;
        else if (key == "--source-inst") args.sources = value;
        else if (key == "--entry") args.entry = value;
        else if (key == "--max-output-instructions") {
            if (!parsePositive(value, args.maxOutputInstructions)) return false;
        } else return false;
    }
    return !args.input.empty() && !args.output.empty() &&
           !args.target.empty() && !args.sources.empty() && !args.entry.empty();
}

std::vector<std::string> splitCsv(const std::string &text) {
    std::vector<std::string> result;
    std::stringstream input(text);
    std::string item;
    while (std::getline(input, item, ',')) {
        if (item.empty()) return {};
        result.push_back(item);
    }
    return result;
}

std::string instructionId(const llvm::Instruction &inst) {
    const llvm::MDNode *metadata = inst.getMetadata(MetadataKey);
    if (!metadata || metadata->getNumOperands() != 1) return {};
    const auto *value =
        llvm::dyn_cast<llvm::MDString>(metadata->getOperand(0).get());
    return value ? value->getString().str() : std::string();
}

std::string basicBlockId(const std::string &instruction) {
    const size_t separator = instruction.rfind(':');
    return separator == std::string::npos
               ? std::string()
               : instruction.substr(0, separator);
}

struct OriginalNode {
    llvm::Instruction *instruction = nullptr;
    dg::LLVMNode *node = nullptr;
};

using NodeMap = std::map<std::string, OriginalNode>;

NodeMap mapOriginalNodes(llvm::Module &module) {
    NodeMap result;
    const auto &constructed = dg::getConstructedFunctions();
    for (llvm::Function &function : module) {
        if (function.isDeclaration()) continue;
        for (llvm::BasicBlock &block : function) {
            for (llvm::Instruction &inst : block) {
                const std::string id = instructionId(inst);
                if (id.empty()) continue;
                result.emplace(
                    id, OriginalNode{&inst, dg::findInstruction(&inst, constructed)});
            }
        }
    }
    return result;
}

std::set<std::string> markedInstructions(const NodeMap &nodes,
                                         uint32_t sliceId) {
    std::set<std::string> result;
    for (const auto &entry : nodes) {
        if (entry.second.node && entry.second.node->getSlice() == sliceId)
            result.insert(entry.first);
    }
    return result;
}

llvm::json::Array strings(const std::set<std::string> &values) {
    llvm::json::Array result;
    for (const std::string &value : values) result.push_back(value);
    return result;
}

llvm::json::Array strings(const std::vector<std::string> &values) {
    llvm::json::Array result;
    for (const std::string &value : values) result.push_back(value);
    return result;
}

} // namespace

int main(int argc, char **argv) {
    llvm::sys::PrintStackTraceOnErrorSignal(argv[0]);
    Args args;
    if (!parseArgs(argc, argv, args)) {
        llvm::errs()
            << "Usage: targetgraph-dg-chop --input TAGGED.bc "
            << "--source-inst BB:ORD[,BB:ORD...] --target-inst BB:ORD "
            << "--entry main --max-output-instructions N --output chop.json\n";
        return 2;
    }
    const std::vector<std::string> requestedSources = splitCsv(args.sources);
    if (requestedSources.empty()) {
        llvm::errs() << "Source list is empty or malformed\n";
        return 2;
    }

    llvm::LLVMContext context;
    llvm::SMDiagnostic diagnostic;
    std::unique_ptr<llvm::Module> module =
        llvm::parseIRFile(args.input, diagnostic, context);
    if (!module) {
        diagnostic.print(argv[0], llvm::errs());
        return 1;
    }
    if (!module->getFunction(args.entry)) {
        llvm::errs() << "Entry function is absent: " << args.entry << "\n";
        return 1;
    }

    dg::llvmdg::LLVMDependenceGraphOptions options;
    options.entryFunction = args.entry;
    options.preserveDbg = true;
    options.threads = false;
    options.PTAOptions.entryFunction = args.entry;
    options.PTAOptions.analysisType =
        dg::LLVMPointerAnalysisOptions::AnalysisType::fi;
    options.DDAOptions.entryFunction = args.entry;
    options.DDAOptions.undefinedFunsBehavior = dg::dda::READ_ARGS;
    options.CDAOptions.algorithm =
        dg::ControlDependenceAnalysisOptions::CDAlgorithm::STANDARD;
    options.CDAOptions.interprocedural = true;
    options.CDAOptions._icfg = false;
    options.CDAOptions.setNodePerInstruction(false);

    dg::llvmdg::LLVMDependenceGraphBuilder builder(module.get(), options);
    std::unique_ptr<dg::LLVMDependenceGraph> graph = builder.build();
    if (!graph) {
        llvm::errs() << "Upstream DG failed to construct a dependence graph\n";
        return 1;
    }
    const NodeMap originalNodes = mapOriginalNodes(*module);
    const auto targetIt = originalNodes.find(args.target);
    if (targetIt == originalNodes.end() || !targetIt->second.node) {
        llvm::errs() << "Target instruction is not represented in DG: "
                     << args.target << "\n";
        return 1;
    }

    // Upstream DG performs both walks. Different IDs let us project each
    // marked set without mutating LLVM or implementing our own traversal.
    const uint32_t backwardId = 1;
    dg::WalkAndMark<dg::LLVMNode> backward(false);
    backward.mark(targetIt->second.node, backwardId);
    const std::set<std::string> backwardInstructions =
        markedInstructions(originalNodes, backwardId);

    llvm::json::Array anchors;
    std::set<std::string> unionInstructions;
    std::set<std::string> unionBlocks;
    bool outputComplete = true;
    uint32_t nextSliceId = 2;
    for (const std::string &source : requestedSources) {
        llvm::json::Object anchor;
        anchor["source_instruction_id"] = source;
        const auto sourceIt = originalNodes.find(source);
        const bool resolved =
            sourceIt != originalNodes.end() && sourceIt->second.node;
        anchor["source_resolved"] = resolved;
        if (!resolved) {
            anchor["sink_reachable"] = false;
            anchor["forward_instruction_count"] = 0;
            anchor["backward_instruction_count"] =
                static_cast<int64_t>(backwardInstructions.size());
            anchor["chop_instruction_count"] = 0;
            anchor["instruction_ids"] = llvm::json::Array();
            anchor["basic_blocks"] = llvm::json::Array();
            anchors.push_back(std::move(anchor));
            continue;
        }

        const uint32_t forwardId = nextSliceId++;
        dg::WalkAndMark<dg::LLVMNode> forward(true);
        forward.mark(sourceIt->second.node, forwardId);
        const bool sinkReachable =
            targetIt->second.node->getSlice() == forwardId;
        const std::set<std::string> forwardInstructions =
            markedInstructions(originalNodes, forwardId);
        std::set<std::string> chopInstructions;
        std::set_intersection(
            forwardInstructions.begin(), forwardInstructions.end(),
            backwardInstructions.begin(), backwardInstructions.end(),
            std::inserter(chopInstructions, chopInstructions.end()));
        std::set<std::string> blocks;
        for (const std::string &id : chopInstructions) {
            const std::string block = basicBlockId(id);
            if (!block.empty()) blocks.insert(block);
        }
        if (chopInstructions.size() > args.maxOutputInstructions) {
            outputComplete = false;
            chopInstructions.clear();
            blocks.clear();
        }
        if (sinkReachable && outputComplete) {
            unionInstructions.insert(chopInstructions.begin(),
                                     chopInstructions.end());
            unionBlocks.insert(blocks.begin(), blocks.end());
        }
        anchor["sink_reachable"] = sinkReachable;
        anchor["forward_instruction_count"] =
            static_cast<int64_t>(forwardInstructions.size());
        anchor["backward_instruction_count"] =
            static_cast<int64_t>(backwardInstructions.size());
        anchor["chop_instruction_count"] =
            static_cast<int64_t>(chopInstructions.size());
        anchor["instruction_ids"] = strings(chopInstructions);
        anchor["basic_blocks"] = strings(blocks);
        anchors.push_back(std::move(anchor));
    }

    llvm::json::Object report;
    report["schema_version"] = 1;
    report["backend"] = "DG/WalkAndMark";
    report["dg_commit"] = DGCommit;
    report["analysis"] = "INTERPROCEDURAL_DEPENDENCE_GRAPH_CHOP";
    report["chop_definition"] = "DG_FORWARD_SOURCE_INTERSECT_DG_BACKWARD_SINK";
    report["chop_core"] = "UPSTREAM_DG_WALKANDMARK";
    report["pointer_analysis"] = "DG_FLOW_INSENSITIVE";
    report["data_dependence"] = "DG_MEMORY_SSA";
    report["control_dependence"] = "DG_STANDARD_INTERPROCEDURAL";
    report["interprocedural"] = true;
    report["context_sensitive"] = false;
    report["observed_call_stack_restricted"] = false;
    report["control_dependencies_included"] = true;
    report["forward_executable_closure_included"] = false;
    report["status"] = "EXPERIMENTAL_ABLATION_ONLY";
    report["target_site_verified"] = false;
    report["entry_function"] = args.entry;
    report["target"] = args.target;
    report["target_resolved"] = true;
    report["requested_source_instructions"] = strings(requestedSources);
    report["backward_instruction_count"] =
        static_cast<int64_t>(backwardInstructions.size());
    report["anchors"] = std::move(anchors);
    report["union_instruction_ids"] = strings(unionInstructions);
    report["union_basic_blocks"] = strings(unionBlocks);
    report["max_output_instructions_per_anchor"] =
        static_cast<int64_t>(args.maxOutputInstructions);
    report["traversal_complete"] = outputComplete;
    report["semantic_warning"] =
        "DG is interprocedural but this graph walk is not call-string or "
        "observed-call-stack sensitive. Source anchors are trace-derived "
        "hypotheses and the approved crash sink remains fixed.";

    std::error_code error;
    llvm::raw_fd_ostream output(args.output, error, llvm::sys::fs::OF_Text);
    if (error) {
        llvm::errs() << "Cannot open output: " << error.message() << "\n";
        return 1;
    }
    output << llvm::formatv("{0:2}\n", llvm::json::Value(std::move(report)));
    return outputComplete ? 0 : 3;
}
