#include "struct_recovery.h"

#include <cassert>
#include <iostream>

using namespace binarylens;

static const StructCandidate* FindCandidate(
    const std::vector<StructCandidate>& candidates,
    const std::string& id
) {
    for (const auto& candidate : candidates) {
        if (candidate.id == id)
            return &candidate;
    }
    return nullptr;
}

int main() {
    const std::string pseudocode = R"CODE(
v1 = *(_DWORD *)(arg1 + 0x0);
*(_QWORD *)(arg1 + 0x8) = v2;
v3 = *((_QWORD *)arg1 + 2);
v4 = *(_DWORD *)(other + 0x0);
)CODE";

    const auto accesses = ExtractStructAccessEvidence(pseudocode);
    assert(accesses.size() == 4);
    assert(accesses[0].base == "arg1");
    assert(accesses[0].offset == 0x0);
    assert(accesses[0].width == 4);
    assert(accesses[1].base == "arg1");
    assert(accesses[1].offset == 0x8);
    assert(accesses[1].width == 8);
    assert(accesses[2].base == "arg1");
    assert(accesses[2].offset == 0x10);
    assert(accesses[2].width == 8);

    const auto grouped = GroupStructAccessEvidence(accesses);
    const StructCandidate* inferred = FindCandidate(grouped, "object_arg1");
    assert(inferred != nullptr);
    assert(inferred->members.size() == 3);
    assert(inferred->size == 0x18);
    assert(FindCandidate(grouped, "object_other") == nullptr);

    StructCandidate valid;
    valid.id = "object_0";
    valid.base = "arg1";
    valid.size = 0x18;
    valid.confidence = 0.90;
    valid.members = {
        {0x00, 4, "flags", "uint32_t", 0.90, "0x401000"},
        {0x08, 8, "name", "char *", 0.84, "0x401010"},
        {0x10, 8, "capacity", "uint64_t", 0.88, "0x401020"}
    };
    std::string reason;
    assert(ValidateStructCandidate(valid, &reason));

    StructCandidate overlap = valid;
    overlap.members[1].offset = 0x02;
    assert(!ValidateStructCandidate(overlap, &reason));
    assert(reason == "members overlap");

    const std::string response = R"INI(
[StructMembers]
object_0.0x00=name=flags;type=uint32_t;size=4;confidence=0.90;evidence=0x401000
object_0.0x08=name=name;type=char *;size=8;confidence=0.84;evidence=0x401010
object_0.0x10=name=capacity;type=uint64_t;size=8;confidence=0.88;evidence=0x401020
[StructCandidates]
object_0=base=arg1;size=0x18;confidence=0.90
[StructBindings]
object_0=base=arg1;type=pointer;confidence=0.91
)INI";
    std::vector<StructCandidate> parsed;
    std::vector<StructBindingCandidate> bindings;
    assert(ParseStructResponseText(response, &parsed, &bindings, &reason));
    const StructCandidate* parsed_candidate = FindCandidate(parsed, "object_0");
    assert(parsed_candidate != nullptr);
    assert(parsed_candidate->base == "arg1");
    assert(parsed_candidate->members.size() == 3);
    assert(bindings.size() == 1);
    assert(bindings[0].base == "arg1");
    assert(ValidateStructCandidate(*parsed_candidate, &reason));

    const std::string evidence = FormatStructAccessEvidence(accesses);
    assert(evidence.find("offset=0x10") != std::string::npos);
    assert(evidence.find("Do not invent a struct") == std::string::npos);

    std::cout << "struct_recovery_test: all checks passed\n";
    return 0;
}
