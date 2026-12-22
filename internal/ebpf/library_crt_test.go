package ebpf

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAWSCRTCandidates: the AWS Common Runtime is found under each name
// and in each place it is installed, the AWS CLI's own copy first.
func TestAWSCRTCandidates(t *testing.T) {
	root := t.TempDir()
	touch := func(path string) string {
		full := filepath.Join(root, path)
		require.NoError(t, os.MkdirAll(filepath.Dir(full), 0o755))
		require.NoError(t, os.WriteFile(full, nil, 0o644))
		return full
	}
	// pip on a RHEL-family host: beside the awscrt package, named for the interpreter.
	rhel := touch("usr/lib64/python3.9/site-packages/_awscrt.cpython-39-x86_64-linux-gnu.so")
	// A Debian package: inside the awscrt package.
	debian := touch("usr/lib/python3/dist-packages/awscrt/_awscrt.abi3.so")
	// pip as root.
	local := touch("usr/local/lib/python3.12/site-packages/awscrt/_awscrt.abi3.so")
	// The AWS CLI v2 installer; "current" is a symlink to the version.
	cli := touch("usr/local/aws-cli/v2/2.15.31/dist/_awscrt.abi3.so")
	require.NoError(t, os.Symlink("2.15.31", filepath.Join(root, "usr/local/aws-cli/v2/current")))
	// Not the library.
	touch("usr/lib64/python3.9/site-packages/awscrt/__init__.py")
	touch("usr/lib64/python3.9/site-packages/awscrt/s3.py")
	touch("usr/lib64/python2.7/site-packages/_awscrt.so")

	got := awsCRTCandidates(root)

	current := filepath.Join(root, "usr/local/aws-cli/v2/current/dist/_awscrt.abi3.so")
	assert.Equal(t, []string{current, cli, debian, rhel, local}, got)
}

// TestAWSCRTCandidatesOnAHostWithoutIt: nothing installed, nothing found.
func TestAWSCRTCandidatesOnAHostWithoutIt(t *testing.T) {
	assert.Empty(t, awsCRTCandidates(t.TempDir()))
}
