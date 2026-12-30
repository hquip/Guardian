package host

type EbpfProgramFixture = ebpfProgram
type EbpfPIDFixture = ebpfPID

func DescribeEbpfProgramFixture(p EbpfProgramFixture) string { return p.describe() }
