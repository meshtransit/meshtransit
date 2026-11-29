//go:build dexbroker

package main

import (
	"errors"
	"testing"

	"meshtransit.net/core/internal/adapter/sesmail"
	"meshtransit.net/core/internal/adapter/smtpmail"
)

func TestPermanentMailFailure(t *testing.T) {
	t.Parallel()
	for name, test := range map[string]struct {
		err  error
		want bool
	}{
		"invalid SMTP address":      {errors.Join(smtpmail.ErrInvalid), true},
		"invalid SES message":       {sesmail.ErrInvalid, true},
		"SMTP 5xx without a reason": {smtpmail.ErrRejected, false},
		"SES paused account":        {sesmail.ErrRejected, false},
		"transport down":            {smtpmail.ErrUnavailable, false},
		"other":                     {errors.New("timeout"), false},
	} {
		if got := permanentMailFailure(test.err); got != test.want {
			t.Errorf("%s: %v, want %v", name, got, test.want)
		}
	}
}
