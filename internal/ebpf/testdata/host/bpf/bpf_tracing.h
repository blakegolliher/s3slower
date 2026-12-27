// Stands in for libbpf's header of this name: x86-64 as in the BPF object,
// whatever machine the tests run on.
#define PT_REGS_PARM1(ctx) ((ctx)->di)
#define PT_REGS_PARM2(ctx) ((ctx)->si)
#define PT_REGS_PARM3(ctx) ((ctx)->dx)
#define PT_REGS_PARM4(ctx) ((ctx)->cx)
#define PT_REGS_RC(ctx) ((ctx)->ax)
