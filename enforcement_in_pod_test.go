package solution

import (
	"context"
	"strings"
	"testing"
)

// A permissive run (hop/ENFORCEMENT=warn) lets through routes the authority
// refused. It is a local diagnosis: in a pod the boot is refused, and the
// refusal names the key to remove.
func TestValidateRefusesAdvisoryRoutesInAPod(t *testing.T) {
	err := config{routeAdvisory: true, inPod: true}.validate()
	if err == nil {
		t.Fatal("validate() accepted hop/ENFORCEMENT=warn in a pod")
	}
	for _, want := range []string{EnforcementGroup + "/" + EnforcementKey, kubernetesServiceHostEnvironmentVariable} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("the refusal does not name %s: %v", want, err)
		}
	}
}

// Outside a pod the permissive run stays available, and in a pod an enforcing
// runtime is not refused for it: neither case may produce this refusal.
func TestValidateKeepsAdvisoryRoutesOutsideAPodAndEnforcementInOne(t *testing.T) {
	for name, cfg := range map[string]config{
		"advisory outside a pod": {routeAdvisory: true},
		"enforcing in a pod":     {inPod: true},
	} {
		if err := cfg.validate(); err != nil && strings.Contains(err.Error(), EnforcementKey) {
			t.Errorf("%s: refused for the enforcement key: %v", name, err)
		}
	}
}

// loadConfig takes the deployed fact from the kubelet's variable, which no
// workspace configuration can set or clear.
func TestLoadConfigReadsThePodFactFromTheKubelet(t *testing.T) {
	t.Setenv(kubernetesServiceHostEnvironmentVariable, "")
	if loadConfig(context.Background(), nil).inPod {
		t.Error("inPod is set with no " + kubernetesServiceHostEnvironmentVariable)
	}
	t.Setenv(kubernetesServiceHostEnvironmentVariable, "10.0.0.1")
	if !loadConfig(context.Background(), nil).inPod {
		t.Error("inPod is not set although " + kubernetesServiceHostEnvironmentVariable + " is")
	}
}
