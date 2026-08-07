#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace binarylens {

struct StructAccessEvidence {
    std::string base;
    uint64_t offset = 0;
    uint32_t width = 0;
    std::string type_hint;
    std::string operation;
    std::string source;
};

struct StructMemberCandidate {
    uint64_t offset = 0;
    uint32_t size = 0;
    std::string name;
    std::string type;
    double confidence = 0.0;
    std::string evidence;
};

struct StructCandidate {
    std::string id;
    std::string base;
    uint64_t size = 0;
    double confidence = 0.0;
    std::vector<StructMemberCandidate> members;
};

struct StructBindingCandidate {
    std::string object_id;
    std::string base;
    std::string binding_type;
    double confidence = 0.0;
};

// Extract constant-offset accesses such as *(_DWORD *)(obj + 0x8) from
// Hex-Rays text. This is evidence collection only; it never guesses a type.
std::vector<StructAccessEvidence> ExtractStructAccessEvidence(const std::string& pseudocode);

// Group accesses that share a base into conservative object candidates.
std::vector<StructCandidate> GroupStructAccessEvidence(
    const std::vector<StructAccessEvidence>& accesses,
    size_t minimum_members = 2
);

// Validate a fixed-layout candidate before it reaches IDA's type system.
bool ValidateStructCandidate(const StructCandidate& candidate, std::string* reason = nullptr);

// Parse the structured response emitted in [StructCandidates], [StructMembers]
// and [StructBindings].
bool ParseStructResponseText(
    const std::string& response,
    std::vector<StructCandidate>* candidates,
    std::vector<StructBindingCandidate>* bindings,
    std::string* reason = nullptr
);

std::string FormatStructAccessEvidence(const std::vector<StructAccessEvidence>& accesses);

} // namespace binarylens
