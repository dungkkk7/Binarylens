"""Run with IDA's text interface to validate the SDK struct-building sequence."""

import idc
import ida_typeinf


def main():
    structure = ida_typeinf.tinfo_t()
    assert structure.create_udt(False)

    flags_type = ida_typeinf.tinfo_t()
    pointer_type = ida_typeinf.tinfo_t()
    assert flags_type.parse("uint32_t __binarylens_flags;")
    assert pointer_type.parse("char * __binarylens_name;")

    assert structure.add_udm("flags", flags_type, 0) == ida_typeinf.TERR_OK
    assert structure.add_udm("name", pointer_type, 8 * 8) == ida_typeinf.TERR_OK
    assert structure.set_fixed_struct(True) == ida_typeinf.TERR_OK
    assert structure.set_struct_size(0x18) == ida_typeinf.TERR_OK

    type_name = "BinaryLens_StructSmoke"
    assert structure.set_named_type(None, type_name, 0) == ida_typeinf.TERR_OK

    named = ida_typeinf.tinfo_t()
    assert named.get_named_type(None, type_name, ida_typeinf.BTF_STRUCT)
    assert named.get_size() == 0x18

    pointer = ida_typeinf.tinfo_t()
    assert pointer.create_ptr(named)
    assert pointer.get_size() == 8
    print("ida_struct_smoke: all checks passed")
    idc.qexit(0)


main()
