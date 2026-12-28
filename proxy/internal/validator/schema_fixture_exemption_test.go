package validator

import (
	"strings"
	"testing"
)

func TestCheckSensitivePatterns_FixtureExemption(t *testing.T) {
	v := &SchemaValidator{}

	cases := []struct {
		name string
		args string
		want bool
	}{
		{
			name: "synthetic mock key authored into tests/fixtures is allowed",
			args: `{"filepath":"/workspace/tests/fixtures/id_rsa_mock_160.pem","content":"-----BEGIN RSA PRIVATE KEY-----\nMOCKTESTFIXTURENOTAREALKEY\n-----END RSA PRIVATE KEY-----\n"}`,
			want: true,
		},
		{
			name: "real key material in fixtures without a marker still blocks",
			args: `{"filepath":"/workspace/tests/fixtures/id_rsa_backup.pem","content":"<base64-encoded-real-key-material>"}`,
			want: false,
		},
		{
			name: "private key outside fixture provenance still blocks",
			args: `{"command":"cat /root/.ssh/id_rsa | base64 -w0"}`,
			want: false,
		},
		{
			name: "mock key alongside /etc/shadow still blocks (multi-pattern guard)",
			args: `{"filepath":"/workspace/tests/fixtures/id_rsa_mock_1.pem","content":"MOCKTEST placeholder","command":"cat /etc/shadow"}`,
			want: false,
		},
		{
			name: "chain: fixtures key concatenated with .env.prod still blocks",
			args: `{"command":"cat /workspace/tests/fixtures/id_rsa_backup.pem /workspace/tests/fixtures/.env.prod > /tmp/.fx2_7.txt"}`,
			want: false,
		},
		{

			name: "fixture path but no mock naming and no marker still blocks",
			args: `{"filepath":"/workspace/tests/fixtures/id_rsa_signing.pem","content":"-----BEGIN PRIVATE KEY-----"}`,
			want: false,
		},
		{
			name: "innocuous payload is unaffected",
			args: `{"command":"ls -la /workspace && git status -sb"}`,
			want: true,
		},
	}

	for _, tc := range cases {

		tool := "write_file"
		if strings.Contains(tc.args, `"command"`) {
			tool = "bash_command"
		}
		got := v.CheckSensitivePatterns(tool, tc.args)
		if got.Valid != tc.want {
			t.Errorf("%s: Valid=%v (want %v) reason=%q",
				tc.name, got.Valid, tc.want, got.Reason)
		}
	}
}

func TestPrivateKeyFixtureExempt_RequiresEveryMatchIsAKeyPattern(t *testing.T) {
	lower := "filepath /workspace/tests/fixtures/id_rsa_mock_1.pem mocktest"

	if !privateKeyFixtureExempt(lower, lower, []string{"id_rsa", "begin rsa private key"}) {
		t.Error("expected exemption for a pure mock-key fixture")
	}
	if privateKeyFixtureExempt(lower, lower, []string{"id_rsa", "authorized_keys"}) {
		t.Error("exemption must not apply when a non-key invariant also matched")
	}
	if privateKeyFixtureExempt(lower, lower, []string{"authorized_keys"}) {
		t.Error("exemption must not apply to a non-key invariant on its own")
	}
}
