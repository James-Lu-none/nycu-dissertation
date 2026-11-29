/*
 * Canonical backward ICFG reachability over pinned upstream SVF-2.9.
 *
 * SVF constructs the ICFG and resolves indirect calls with AndersenWaveDiff.
 * This adapter only selects a metadata-tagged target, walks incoming upstream
 * ICFG edges, and projects evidence back to original instruction/BB IDs.
 *
 * The traversal is deliberately context-insensitive: CALL and RETURN edges
 * are not balanced.  Its output is structural reachability evidence, not a
 * vulnerability label and not an observed-call-stack-restricted slice.
 */
#include "SVF-LLVM/LLVMUtil.h"
#include "SVF-LLVM/SVFIRBuilder.h"
#include "Graphs/ICFG.h"
#include "MemoryModel/PointerAnalysis.h"
#include "Util/ExtAPI.h"
#include "WPA/Andersen.h"

#include "llvm/IR/Instructions.h"
#include "llvm/IR/Metadata.h"
#include "llvm/Support/FileSystem.h"
#include "llvm/Support/FormatVariadic.h"
#include "llvm/Support/JSON.h"
#include "llvm/Support/raw_ostream.h"

#include <cerrno>
#include <cstdlib>
#include <map>
#include <queue>
#include <set>
#include <string>
#include <system_error>
#include <unordered_map>
#include <vector>

using namespace SVF;

namespace {
const char *const MetadataKey = "target_graph.inst_id";
const char *const SVFCommit = "0e56bc038bf207a1ca320b5f5ad241e13ab33e14";

struct Args {
    std::string input, output, target, extapi;
    size_t maxNodes = 200000;
    size_t maxEdges = 600000;
};

bool parseSize(const std::string &value, size_t &out) {
    if (value.empty() || value[0] == '-') return false;
    errno = 0;
    char *end = nullptr;
    const unsigned long long number = std::strtoull(value.c_str(), &end, 10);
    if (errno || !end || *end != '\0' || number == 0) return false;
    out = static_cast<size_t>(number);
    return static_cast<unsigned long long>(out) == number;
}

bool parseArgs(int argc, char **argv, Args &args) {
    for (int i = 1; i < argc; i += 2) {
        if (i + 1 >= argc) return false;
        const std::string key(argv[i]), value(argv[i + 1]);
        if (key == "--input") args.input = value;
        else if (key == "--output") args.output = value;
        else if (key == "--target-inst") args.target = value;
        else if (key == "--extapi-bc") args.extapi = value;
        else if (key == "--max-nodes") {
            if (!parseSize(value, args.maxNodes)) return false;
        } else if (key == "--max-edges") {
            if (!parseSize(value, args.maxEdges)) return false;
        } else return false;
    }
    return !args.input.empty() && !args.output.empty() &&
           !args.target.empty() && !args.extapi.empty();
}

const llvm::Instruction *llvmInstruction(const SVFInstruction *instruction) {
    if (!instruction) return nullptr;
    const llvm::Value *value =
        LLVMModuleSet::getLLVMModuleSet()->getLLVMValue(instruction);
    return llvm::dyn_cast_or_null<llvm::Instruction>(value);
}

const llvm::Instruction *llvmInstruction(const ICFGNode *node) {
    if (const auto *intra = SVFUtil::dyn_cast<IntraICFGNode>(node))
        return llvmInstruction(intra->getInst());
    if (const auto *call = SVFUtil::dyn_cast<CallICFGNode>(node))
        return llvmInstruction(call->getCallSite());
    if (const auto *ret = SVFUtil::dyn_cast<RetICFGNode>(node))
        return llvmInstruction(ret->getCallSite());
    return nullptr;
}

std::string instructionId(const llvm::Instruction *instruction) {
    if (!instruction) return {};
    const llvm::MDNode *metadata = instruction->getMetadata(MetadataKey);
    if (!metadata || metadata->getNumOperands() != 1) return {};
    const auto *text =
        llvm::dyn_cast<llvm::MDString>(metadata->getOperand(0).get());
    return text ? text->getString().str() : std::string();
}

std::string instructionId(const ICFGNode *node) {
    return instructionId(llvmInstruction(node));
}

std::string instructionId(const SVFInstruction *instruction) {
    return instructionId(llvmInstruction(instruction));
}

std::string basicBlockId(const std::string &instruction) {
    const size_t separator = instruction.rfind(':');
    return separator == std::string::npos
               ? std::string()
               : instruction.substr(0, separator);
}

const char *nodeKind(const ICFGNode *node) {
    if (SVFUtil::isa<IntraICFGNode>(node)) return "INTRA";
    if (SVFUtil::isa<CallICFGNode>(node)) return "CALL_SITE";
    if (SVFUtil::isa<RetICFGNode>(node)) return "RETURN_SITE";
    if (SVFUtil::isa<FunEntryICFGNode>(node)) return "FUNCTION_ENTRY";
    if (SVFUtil::isa<FunExitICFGNode>(node)) return "FUNCTION_EXIT";
    if (SVFUtil::isa<GlobalICFGNode>(node)) return "GLOBAL";
    return "UNKNOWN";
}

const char *edgeKind(const ICFGEdge *edge) {
    if (edge->isCallCFGEdge()) return "CALL";
    if (edge->isRetCFGEdge()) return "RETURN";
    if (edge->isIntraCFGEdge()) return "INTRA";
    return nullptr;
}

std::string callsiteId(const ICFGEdge *edge) {
    if (const auto *call = SVFUtil::dyn_cast<CallCFGEdge>(edge))
        return instructionId(call->getCallSite());
    if (const auto *ret = SVFUtil::dyn_cast<RetCFGEdge>(edge))
        return instructionId(ret->getCallSite());
    return {};
}
} // namespace

int main(int argc, char **argv) {
    Args args;
    if (!parseArgs(argc, argv, args)) {
        llvm::errs()
            << "Usage: targetgraph-svf-icfg --input TAGGED.bc "
            << "--target-inst BB:ORD --output icfg.json "
            << "--extapi-bc /path/to/extapi.bc "
            << "[--max-nodes N] [--max-edges N]\n";
        return 2;
    }
    if (!ExtAPI::setExtBcPath(args.extapi)) {
        llvm::errs() << "[svf-icfg] Missing/invalid extapi.bc: "
                     << args.extapi << "\n";
        return 2;
    }

    std::vector<std::string> modules{args.input};
    SVFModule *module = LLVMModuleSet::buildSVFModule(modules);
    SVFIRBuilder builder(module);
    SVFIR *ir = builder.build();
    Andersen *pta = AndersenWaveDiff::createAndersenWaveDiff(ir);
    (void)pta;
    ICFG *icfg = ir->getICFG();
    if (!icfg) {
        llvm::errs() << "[svf-icfg] ICFG construction returned null\n";
        return 3;
    }

    std::unordered_map<std::string, std::vector<const ICFGNode *>> byInstruction;
    for (const auto &entry : *icfg) {
        const ICFGNode *node = entry.second;
        const std::string identity = instructionId(node);
        if (!identity.empty()) byInstruction[identity].push_back(node);
    }
    const auto target = byInstruction.find(args.target);
    if (target == byInstruction.end() || target->second.empty()) {
        llvm::errs() << "[svf-icfg] Target instruction has no ICFG node: "
                     << args.target << "\n";
        return 4;
    }

    std::queue<const ICFGNode *> pending;
    std::set<NodeID> visited;
    llvm::json::Array targetSeeds;
    for (const ICFGNode *node : target->second) {
        if (visited.insert(node->getId()).second) {
            pending.push(node);
            targetSeeds.push_back(static_cast<int64_t>(node->getId()));
        }
    }

    llvm::json::Array nodes, edges;
    std::set<std::string> instructions, basicBlocks;
    std::map<std::string, size_t> edgeCounts;
    size_t mappedNodes = 0, unmappedNodes = 0;
    while (!pending.empty()) {
        const ICFGNode *node = pending.front();
        pending.pop();
        if (visited.size() > args.maxNodes || edges.size() > args.maxEdges) {
            llvm::errs()
                << "[svf-icfg] Traversal budget exceeded; refusing partial export\n";
            return 5;
        }

        const std::string identity = instructionId(node);
        llvm::json::Object record;
        record["icfg_id"] = static_cast<int64_t>(node->getId());
        record["kind"] = nodeKind(node);
        record["function"] =
            node->getFun() ? node->getFun()->getName() : std::string();
        if (!identity.empty()) {
            const std::string block = basicBlockId(identity);
            record["instruction_id"] = identity;
            record["bb_id"] = block;
            instructions.insert(identity);
            basicBlocks.insert(block);
            ++mappedNodes;
        } else {
            record["instruction_id"] = nullptr;
            record["bb_id"] = nullptr;
            ++unmappedNodes;
        }
        nodes.push_back(std::move(record));

        for (auto it = node->InEdgeBegin(); it != node->InEdgeEnd(); ++it) {
            const ICFGEdge *edge = *it;
            const char *kind = edgeKind(edge);
            if (!kind) {
                llvm::errs() << "[svf-icfg] Unsupported ICFG edge kind\n";
                return 6;
            }
            const ICFGNode *source = edge->getSrcNode();
            llvm::json::Object relation;
            relation["src_icfg_id"] = static_cast<int64_t>(source->getId());
            relation["dst_icfg_id"] = static_cast<int64_t>(node->getId());
            relation["kind"] = kind;
            const std::string callsite = callsiteId(edge);
            if (edge->isCallCFGEdge() || edge->isRetCFGEdge()) {
                if (callsite.empty()) {
                    llvm::errs()
                        << "[svf-icfg] Interprocedural edge lacks canonical callsite\n";
                    return 7;
                }
                relation["callsite_instruction_id"] = callsite;
            } else {
                relation["callsite_instruction_id"] = nullptr;
            }
            relation["analysis_status"] = "static_may";
            edges.push_back(std::move(relation));
            ++edgeCounts[kind];
            if (edges.size() > args.maxEdges) {
                llvm::errs() << "[svf-icfg] Edge budget exceeded\n";
                return 5;
            }
            if (visited.insert(source->getId()).second) {
                if (visited.size() > args.maxNodes) {
                    llvm::errs() << "[svf-icfg] Node budget exceeded\n";
                    return 5;
                }
                pending.push(source);
            }
        }
    }

    if (!instructions.count(args.target)) {
        llvm::errs() << "[svf-icfg] Target lost during identity projection\n";
        return 4;
    }

    llvm::json::Array instructionJson, blockJson;
    for (const std::string &value : instructions)
        instructionJson.push_back(value);
    for (const std::string &value : basicBlocks)
        blockJson.push_back(value);
    llvm::json::Object countJson;
    for (const auto &entry : edgeCounts)
        countJson[entry.first] = static_cast<int64_t>(entry.second);

    llvm::json::Object report;
    report["schema_version"] = 1;
    report["backend"] = "SVF-2.9/ICFG";
    report["svf_commit"] = SVFCommit;
    report["pointer_analysis"] = "ANDERSEN_WAVE_DIFF";
    report["icfg_kind"] = "SVF_ICFG_WITH_PTA_RESOLVED_INDIRECT_CALLS";
    report["analysis"] = "CONTEXT_INSENSITIVE_BACKWARD_ICFG_REACHABILITY";
    report["status"] = "EXPERIMENTAL_ABLATION_ONLY";
    report["target_site_verified"] = false;
    report["context_sensitive"] = false;
    report["callsite_balanced"] = false;
    report["observed_call_stack_restricted"] = false;
    report["control_flow_included"] = true;
    report["value_flow_included"] = false;
    report["traversal_complete"] = true;
    report["target"] = args.target;
    report["target_seed_icfg_ids"] = std::move(targetSeeds);
    report["icfg_total_nodes"] = static_cast<int64_t>(icfg->getTotalNodeNum());
    report["visited_icfg_nodes"] = static_cast<int64_t>(visited.size());
    report["mapped_icfg_nodes"] = static_cast<int64_t>(mappedNodes);
    report["unmapped_icfg_nodes"] = static_cast<int64_t>(unmappedNodes);
    report["traversed_edges"] = static_cast<int64_t>(edges.size());
    report["edge_kind_counts"] = std::move(countJson);
    report["max_nodes_budget"] = static_cast<int64_t>(args.maxNodes);
    report["max_edges_budget"] = static_cast<int64_t>(args.maxEdges);
    report["instruction_ids"] = std::move(instructionJson);
    report["basic_blocks"] = std::move(blockJson);
    report["icfg_nodes"] = std::move(nodes);
    report["icfg_edges"] = std::move(edges);
    report["semantic_warning"] =
        "Upstream SVF ICFG edges are traversed context-insensitively. CALL "
        "and RETURN edges are not balanced, and the result is structural "
        "reachability rather than vulnerability relevance.";

    std::error_code error;
    llvm::raw_fd_ostream output(args.output, error, llvm::sys::fs::OF_Text);
    if (error) {
        llvm::errs() << "[svf-icfg] Cannot open output: " << error.message()
                     << "\n";
        return 8;
    }
    output << llvm::formatv("{0:2}\n", llvm::json::Value(std::move(report)));
    output.flush();
    return output.has_error() ? 8 : 0;
}
