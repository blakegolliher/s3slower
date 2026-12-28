package ebpf

import (
	"errors"
	"os"
	"testing"

	"github.com/cilium/ebpf"
	"github.com/cilium/ebpf/rlimit"
	"github.com/stretchr/testify/require"
)

// The kernel has the last word on the BPF programs. This asks it, without
// attaching any of them. It takes root:
//
//	go test -exec sudo -run TestKernelAcceptsPrograms -v ./internal/ebpf
func TestKernelAcceptsPrograms(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("loading BPF programs takes root")
	}
	require.NoError(t, rlimit.RemoveMemlock())
	spec, err := loadBpf()
	require.NoError(t, err)

	for name, prog := range spec.Programs {
		t.Run(name, func(t *testing.T) {
			alone := spec.Copy()
			alone.Programs = map[string]*ebpf.ProgramSpec{name: prog}
			coll, err := ebpf.NewCollectionWithOptions(alone, ebpf.CollectionOptions{
				Programs: ebpf.ProgramOptions{LogLevel: ebpf.LogLevelStats},
			})
			var refused *ebpf.VerifierError
			if errors.As(err, &refused) {
				t.Fatalf("%+v", refused)
			}
			require.NoError(t, err)
			defer coll.Close()
			t.Log(coll.Programs[name].VerifierLog)
		})
	}
}
