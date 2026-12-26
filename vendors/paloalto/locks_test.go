package paloalto_test

import (
	"testing"

	"github.com/gatework/firemon/vendors/paloalto"
)

func TestCandidateIdentity(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"11.1.8-h1", "11.2.0", "12.1.3"} {
		admin, got, ok := paloalto.CandidateIdentity("ops_1@fw(active)> ", "sw-version: "+version+"\r\nmulti-vsys: off")
		if !ok || admin != "ops_1" || got != version {
			t.Errorf("unexpected admin=%q version=%q ok=%t", admin, got, ok)
		}
	}
	const info = "sw-version: 11.2.0\nmulti-vsys: off"
	for _, prompt := range []string{"admin@fw#", "fw>", "domain\\user@fw>", "a b@fw>", "a@fw>\nb@fw>"} {
		if _, _, ok := paloalto.CandidateIdentity(prompt, info); ok {
			t.Errorf("accepted ambiguous prompt %q", prompt)
		}
	}
	for _, invalid := range []string{"sw-version: 11.2.0", "multi-vsys: off", "sw-version: 11.2.0\nmulti-vsys: on", info + "\nsw-version: 11.2.0", info + "\nmulti-vsys: off", "sw-version: 11.2.1-beta\nmulti-vsys: off", "sw-version: 10.2.2\nmulti-vsys: off"} {
		if _, _, ok := paloalto.CandidateIdentity("admin@fw>", invalid); ok {
			t.Errorf("accepted uncertain scope %q", invalid)
		}
	}
}

func TestOwnsCandidateLock(t *testing.T) {
	t.Parallel()
	const row = "admin  1  shared  firemon-token"
	if !paloalto.OwnsCandidateLock("Admin  Scope  Comment\n"+row, "admin", "firemon-token") {
		t.Fatal("lost owned lock")
	}
	for _, invalid := range []string{"other 1 shared firemon-token", row + "x", "admin\nother firemon-token", row + "\n" + row, "admin firemon-token unrelated", ""} {
		if paloalto.OwnsCandidateLock(invalid, "admin", "firemon-token") {
			t.Errorf("trusted ambiguous listing %q", invalid)
		}
	}
}
