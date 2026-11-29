/*
 * Context-matched source-to-sink value-flow chops using SVF-2.9.
 *
 * Core reachability and chopping are provided by upstream SVF SrcSnkDDA.
 * This file is deliberately only an adapter for TargetGraph instruction
 * identities, criteria selection, fail-closed limits, and JSON export.
 *
 * This is NOT a reimplementation of program slicing.  It also must not be
 * described as observed-call-stack restricted: SrcSnkDDA matches realizable
 * call/return contexts, while the dynamic trace is used outside this tool to
 * propose source anchors.
 */
#include "SABER/SrcSnkDDA.h"
#include "SVF-LLVM/LLVMUtil.h"
#include "SVF-LLVM/SVFIRBuilder.h"
#include "Util/CommandLine.h"
#include "Util/ExtAPI.h"

#include "llvm/IR/Instructions.h"
#include "llvm/IR/Metadata.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/raw_ostream.h"

#include <cerrno>
#include <algorithm>
#include <cstdlib>
#include <map>
#include <set>
#include <sstream>
#include <string>
#include <system_error>
#include <unordered_map>
#include <utility>
#include <vector>

using namespace SVF;

namespace {
const char *const MetadataKey = "target_graph.inst_id";
const char *const SVFCommit = "0e56bc038bf207a1ca320b5f5ad241e13ab33e14";

struct Args {
    std::string input;
    std::string output;
    std::string target;
    std::string sources;
    std::string extapi;
    size_t max_output_nodes = 100000;
    unsigned context_limit = 3;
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
        else if (key == "--extapi-bc") args.extapi = value;
        else if (key == "--max-output-nodes") {
            if (!parsePositive(value, args.max_output_nodes)) return false;
        } else if (key == "--context-limit") {
            size_t parsed = 0;
            if (!parsePositive(value, parsed) || parsed > 1024) return false;
            args.context_limit = static_cast<unsigned>(parsed);
        } else {
            return false;
        }
    }
    return !args.input.empty() && !args.output.empty() &&
           !args.target.empty() && !args.sources.empty() &&
           !args.extapi.empty();
}

bool parseInstructionList(const std::string &csv,
                          std::vector<std::string> &ordered) {
    std::stringstream stream(csv);
    std::string item;
    std::set<std::string> unique;
    while (std::getline(stream, item, ',')) {
        const size_t first = item.find_first_not_of(" \t\r\n");
        const size_t last = item.find_last_not_of(" \t\r\n");
        if (first == std::string::npos || last == std::string::npos)
            return false;
        const std::string value = item.substr(first, last - first + 1);
        if (!unique.insert(value).second) return false;
        ordered.push_back(value);
    }
    return !ordered.empty();
}

const llvm::Instruction *llvmInstructionFor(const VFGNode *node) {
    const ICFGNode *icfg = node->getICFGNode();
    if (!icfg) return nullptr;
    const SVFInstruction *svfInst = nullptr;
    if (const auto *intra = SVFUtil::dyn_cast<IntraICFGNode>(icfg))
        svfInst = intra->getInst();
    else if (const auto *call = SVFUtil::dyn_cast<CallICFGNode>(icfg))
        svfInst = call->getCallSite();
    else if (const auto *ret = SVFUtil::dyn_cast<RetICFGNode>(icfg))
        svfInst = ret->getCallSite();
    if (!svfInst) return nullptr;
    const llvm::Value *value =
        LLVMModuleSet::getLLVMModuleSet()->getLLVMValue(svfInst);
    return llvm::dyn_cast_or_null<llvm::Instruction>(value);
}

std::string instructionId(const VFGNode *node) {
    const llvm::Instruction *inst = llvmInstructionFor(node);
    if (!inst) return {};
    const llvm::MDNode *metadata = inst->getMetadata(MetadataKey);
    if (!metadata || metadata->getNumOperands() != 1) return {};
    const auto *value =
        llvm::dyn_cast<llvm::MDString>(metadata->getOperand(0).get());
    return value ? value->getString().str() : std::string();
}

std::string basicBlockId(const std::string &instId) {
    const size_t separator = instId.rfind(':');
    return separator == std::string::npos
               ? std::string()
               : instId.substr(0, separator);
}

void configureUpstreamSaber(unsigned contextLimit) {
    std::vector<std::string> values{
        "targetgraph-svf-chop",
        "-saber-full-svfg",
        "-cxt-limit",
        std::to_string(contextLimit),
    };
    std::vector<char *> argv;
    argv.reserve(values.size());
    for (std::string &value : values) argv.push_back(&value[0]);
    OptionBase::parseOptions(static_cast<int>(argv.size()), argv.data(),
                             "TargetGraph SVF chop adapter", "");
}

struct AnchorResult {
    std::set<NodeID> sourceSeeds;
    std::set<NodeID> reachedSinkSeeds;
    std::set<NodeID> chopNodes;
    std::set<std::string> instructions;
    std::set<std::string> basicBlocks;
    size_t forwardNodes = 0;
};

class MetadataChop final : public SrcSnkDDA {
public:
    MetadataChop(std::vector<std::string> sourceIds, std::string targetId,
                 size_t maxOutputNodes)
        : requestedSources(std::move(sourceIds)),
          requestedTarget(std::move(targetId)),
          maxNodes(maxOutputNodes) {
        sourceSet.insert(requestedSources.begin(), requestedSources.end());
    }

    void run(SVFIR *ir) { analyze(ir->getModule()); }

    void initSrcs() override {
        for (const auto &entry : *getSVFG()) {
            const SVFGNode *node = entry.second;
            const std::string id = instructionId(node);
            if (!id.empty() && sourceSet.count(id)) {
                addToSources(node);
                results[id].sourceSeeds.insert(node->getId());
            }
        }
    }

    void initSnks() override {
        for (const auto &entry : *getSVFG()) {
            const SVFGNode *node = entry.second;
            if (instructionId(node) == requestedTarget) {
                addToSinks(node);
                targetSeeds.insert(node->getId());
            }
        }
    }

    void reportBug(ProgSlice *slice) override {
        const std::string source = instructionId(slice->getSource());
        if (source.empty()) return;
        AnchorResult &result = results[source];
        result.sourceSeeds.insert(slice->getSource()->getId());
        result.forwardNodes += slice->getForwardSliceSize();
        for (auto it = slice->sinksBegin(); it != slice->sinksEnd(); ++it)
            result.reachedSinkSeeds.insert((*it)->getId());
        for (auto it = slice->backwardSliceBegin();
             it != slice->backwardSliceEnd(); ++it) {
            const SVFGNode *node = *it;
            result.chopNodes.insert(node->getId());
            if (result.chopNodes.size() > maxNodes) {
                outputBudgetExceeded = true;
                continue;
            }
            const std::string id = instructionId(node);
            if (!id.empty()) {
                result.instructions.insert(id);
                result.basicBlocks.insert(basicBlockId(id));
            }
        }
    }

    bool hasResolvableCriteria() const {
        if (targetSeeds.empty()) return false;
        bool anySource = false;
        for (const std::string &source : requestedSources) {
            const auto it = results.find(source);
            if (it != results.end() && !it->second.sourceSeeds.empty())
                anySource = true;
        }
        return anySource;
    }

    bool budgetExceeded() const { return outputBudgetExceeded; }

    llvm::json::Object makeReport(unsigned contextLimit) const {
        llvm::json::Array targetSeedJson;
        for (NodeID id : targetSeeds)
            targetSeedJson.push_back(static_cast<int64_t>(id));

        llvm::json::Array anchors;
        std::set<std::string> unionInstructions;
        std::set<std::string> unionBlocks;
        for (const std::string &source : requestedSources) {
            llvm::json::Object anchor;
            anchor["source_instruction_id"] = source;
            const auto found = results.find(source);
            if (found == results.end()) {
                anchor["source_seed_svfg_ids"] = llvm::json::Array();
                anchor["source_resolved"] = false;
                anchor["sink_reachable"] = false;
                anchor["reached_sink_svfg_ids"] = llvm::json::Array();
                anchor["forward_svfg_nodes"] = 0;
                anchor["chop_svfg_nodes"] = 0;
                anchor["instruction_ids"] = llvm::json::Array();
                anchor["basic_blocks"] = llvm::json::Array();
                anchors.push_back(std::move(anchor));
                continue;
            }
            const AnchorResult &result = found->second;
            llvm::json::Array sourceSeedsJson, reachedSinksJson;
            llvm::json::Array instructionsJson, blocksJson;
            for (NodeID id : result.sourceSeeds)
                sourceSeedsJson.push_back(static_cast<int64_t>(id));
            for (NodeID id : result.reachedSinkSeeds)
                reachedSinksJson.push_back(static_cast<int64_t>(id));
            for (const std::string &id : result.instructions) {
                instructionsJson.push_back(id);
                unionInstructions.insert(id);
            }
            for (const std::string &id : result.basicBlocks) {
                blocksJson.push_back(id);
                unionBlocks.insert(id);
            }
            anchor["source_resolved"] = !result.sourceSeeds.empty();
            anchor["source_seed_svfg_ids"] = std::move(sourceSeedsJson);
            anchor["sink_reachable"] = !result.reachedSinkSeeds.empty();
            anchor["reached_sink_svfg_ids"] = std::move(reachedSinksJson);
            anchor["forward_svfg_nodes"] =
                static_cast<int64_t>(result.forwardNodes);
            anchor["chop_svfg_nodes"] =
                static_cast<int64_t>(result.chopNodes.size());
            anchor["instruction_ids"] = std::move(instructionsJson);
            anchor["basic_blocks"] = std::move(blocksJson);
            anchors.push_back(std::move(anchor));
        }

        llvm::json::Array unionInstructionJson, unionBlockJson;
        for (const std::string &id : unionInstructions)
            unionInstructionJson.push_back(id);
        for (const std::string &id : unionBlocks)
            unionBlockJson.push_back(id);

        llvm::json::Object report;
        report["schema_version"] = 1;
        report["backend"] = "SVF-2.9/SrcSnkDDA";
        report["svf_commit"] = SVFCommit;
        report["pointer_analysis"] = "ANDERSEN_WAVE_DIFF";
        report["svfg_kind"] = "SABER_FULL_SVFG";
        report["analysis"] = "CONTEXT_MATCHED_SOURCE_SINK_VALUE_FLOW_CHOP";
        report["chop_core"] = "UPSTREAM_SVF_SRCSNKDDA";
        report["context_sensitive"] = true;
        report["context_limit"] = static_cast<int64_t>(contextLimit);
        report["observed_call_stack_restricted"] = false;
        report["control_dependencies_included"] = false;
        report["status"] = "EXPERIMENTAL_ABLATION_ONLY";
        report["target_site_verified"] = false;
        report["target"] = requestedTarget;
        report["target_seed_svfg_ids"] = std::move(targetSeedJson);
        llvm::json::Array requested;
        for (const std::string &source : requestedSources)
            requested.push_back(source);
        report["requested_source_instructions"] = std::move(requested);
        report["anchors"] = std::move(anchors);
        report["union_instruction_ids"] = std::move(unionInstructionJson);
        report["union_basic_blocks"] = std::move(unionBlockJson);
        report["max_output_nodes_per_anchor"] =
            static_cast<int64_t>(maxNodes);
        report["traversal_complete"] = !outputBudgetExceeded;
        report["semantic_warning"] =
            "Sources are trace-derived hypotheses; sink remains the approved "
            "fault target. Context matching enforces realizable call/return "
            "paths but is not restricted to the observed crash call stack.";
        return report;
    }

private:
    std::vector<std::string> requestedSources;
    std::set<std::string> sourceSet;
    std::string requestedTarget;
    size_t maxNodes;
    bool outputBudgetExceeded = false;
    std::set<NodeID> targetSeeds;
    std::map<std::string, AnchorResult> results;
};
} // namespace

int main(int argc, char **argv) {
    Args args;
    if (!parseArgs(argc, argv, args)) {
        llvm::errs()
            << "Usage: targetgraph-svf-chop --input TAGGED.bc "
            << "--source-inst BB:ORD[,BB:ORD...] --target-inst BB:ORD "
            << "--output chop.json --extapi-bc /path/to/extapi.bc "
            << "[--context-limit 3] [--max-output-nodes 100000]\n";
        return 2;
    }
    std::vector<std::string> sources;
    if (!parseInstructionList(args.sources, sources)) {
        llvm::errs() << "[svf-chop] Empty or duplicate source criterion\n";
        return 2;
    }
    if (std::find(sources.begin(), sources.end(), args.target) != sources.end()) {
        llvm::errs() << "[svf-chop] Source and sink must be distinct\n";
        return 2;
    }
    if (!ExtAPI::setExtBcPath(args.extapi)) {
        llvm::errs() << "[svf-chop] Missing/invalid extapi.bc: "
                     << args.extapi << "\n";
        return 2;
    }

    configureUpstreamSaber(args.context_limit);
    std::vector<std::string> modules{args.input};
    SVFModule *module = LLVMModuleSet::buildSVFModule(modules);
    SVFIRBuilder irBuilder(module);
    SVFIR *ir = irBuilder.build();

    MetadataChop analyzer(sources, args.target, args.max_output_nodes);
    analyzer.run(ir);
    if (!analyzer.hasResolvableCriteria()) {
        llvm::errs()
            << "[svf-chop] Target or every source instruction has no SVFG "
            << "node; no source-to-sink query can be evaluated\n";
        return 4;
    }
    if (analyzer.budgetExceeded()) {
        llvm::errs()
            << "[svf-chop] Output-node budget exceeded; refusing partial export\n";
        return 5;
    }

    llvm::json::Object report = analyzer.makeReport(args.context_limit);
    std::error_code error;
    llvm::raw_fd_ostream output(args.output, error, llvm::sys::fs::OF_Text);
    if (error) {
        llvm::errs() << "[svf-chop] Cannot open output: " << error.message()
                     << "\n";
        return 6;
    }
    output << llvm::formatv("{0:2}", llvm::json::Value(std::move(report)))
           << "\n";
    output.flush();
    return output.has_error() ? 6 : 0;
}
