package main

import (
	"context"
	"testing"
)

func TestUserControlRejectsOptionsAndRootBeforeRunningCommands(t *testing.T) {
	for _, username := range []string{"", "-a", "--all", "bad\nuser", "name:password", "root"} {
		for _, action := range []string{"user-lock", "user-unlock"} {
			out, _, code, msg := controlUser(context.Background(), username, action)
			if code == 0 || msg == "" || out != "" {
				t.Fatalf("unsafe account operation: %q %q: %s %s", username, action, out, msg)
			}
		}
	}
}

func TestUnlockPreservesDisabledPasswords(t *testing.T) {
	for _, field := range []string{"!", "!!", "*", "!*", "!!$6$salt$test"} {
		a, err := parseAccount("test", "test:x:1001:1001::/home/test:/usr/sbin/nologin", "test:"+field+":20000:0:99999:7::1:")
		if err != nil {
			t.Fatal(err)
		}
		state, err := unlockState(a, nil)
		if err != nil || !state.PasswordDisabled || state.Expiry != "" || state.Shell != "/bin/bash" {
			t.Fatalf("%q: %#v %v", field, state, err)
		}
		if _, err = unlockState(a, &accountState{UID: 1001, Shell: "/bin/sh"}); err == nil {
			t.Fatal("missing password must never be enabled")
		}
	}
	if !lockedPasswordStatus("LK") || !lockedPasswordStatus("L") || lockedPasswordStatus("PS") {
		t.Fatal("unexpected password status")
	}
}

func TestRestoreAccountState(t *testing.T) {
	a, err := parseAccount("test", "test:x:1001:1001::/home/test:/usr/sbin/nologin", "test:!$y$salt$test:20000:0:99999:7::1:")
	if err != nil {
		t.Fatal(err)
	}
	for _, disabled := range []bool{false, true} {
		saved := accountState{UID: 1001, Shell: "/bin/sh", Expiry: "23000", PasswordDisabled: disabled}
		restored, err := unlockState(a, &saved)
		if err != nil || restored != saved {
			t.Fatalf("%#v %v", restored, err)
		}
	}
	if _, err := unlockState(a, &accountState{UID: 1002, Shell: "/bin/sh"}); err == nil {
		t.Fatal("restored a different account")
	}
	a.Expiry = "12345"
	if _, err := unlockState(a, nil); err == nil {
		t.Fatal("cleared unrelated expiry")
	}
	if _, err := parseAccount("alias", "alias:x:0:0::/root:/bin/bash", "alias:!:0:0:99999:7:::"); err == nil {
		t.Fatal("accepted uid 0")
	}
}
