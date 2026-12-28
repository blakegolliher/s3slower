package ebpf

import (
	"crypto/sha256"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The BPF object is checked in, so nothing but this shows that its source was
// changed and it was not.
func TestObjectIsOfThisSource(t *testing.T) {
	sums, err := os.ReadFile("bpf_x86_bpfel.sha256")
	require.NoError(t, err)
	files := 0
	for _, line := range strings.Split(strings.TrimSpace(string(sums)), "\n") {
		if strings.HasPrefix(line, "#") {
			continue
		}
		sum, name, _ := strings.Cut(line, "  ")
		data, err := os.ReadFile(name)
		require.NoError(t, err)
		assert.Equal(t, sum, fmt.Sprintf("%x", sha256.Sum256(data)), "%s has changed: run make generate", name)
		files++
	}
	assert.Equal(t, 3, files)
}
