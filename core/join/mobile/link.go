package mobile

import (
	"errors"
	"fmt"
	"strings"

	"github.com/galderwood/hogman/core/join/internal/link"
	"github.com/galderwood/hogman/core/join/internal/penlock"
)

// sanitizeSecretError ensures error messages returned for secret-bearing join
// links or Pen Lock tokens never echo raw input, URL fragments, or secret seeds.
func sanitizeSecretError(rawInput string, err error) error {
	if err == nil {
		return nil
	}
	msg := err.Error()
	echoed := penlock.MsgEchoesSecretInput([]string{rawInput}, msg)
	if !echoed {
		if _, frag, ok := strings.Cut(rawInput, "#"); ok && len(frag) >= 8 {
			if strings.Contains(msg, frag) {
				echoed = true
			} else {
				for _, kv := range strings.Split(frag, "&") {
					if _, val, hasEq := strings.Cut(kv, "="); hasEq && len(val) >= 8 && strings.Contains(msg, val) {
						echoed = true
						break
					}
				}
			}
		}
	}
	if !echoed {
		return err
	}
	var ce *codedError
	if errors.As(err, &ce) {
		return newCodedError(ce.code, "invalid join link or token")
	}
	return errors.New("invalid join link or token")
}

// ParseLink validates a join link or non-URL Pen Lock join token without
// returning or echoing any secret tokens, URL fragments, or member seeds.
func (c *Controller) ParseLink(rawLink string) (*ParsedLink, error) {
	if err := checkMaxLen("link", rawLink, MaxLinkBytes); err != nil {
		return nil, err
	}

	kind, tok, err := penlock.ClassifyJoinInput(rawLink)
	if tok != nil {
		defer tok.Zeroize()
	}
	switch kind {
	case penlock.JoinInputDisallowedURL:
		return nil, sanitizeSecretError(rawLink, newCodedError("disallowed_seed_url", err.Error()))
	case penlock.JoinInputInvalidPenLock:
		return nil, sanitizeSecretError(rawLink, err)
	case penlock.JoinInputPenLockSeed, penlock.JoinInputPenLockGroup:
		l, lerr := link.Parse(tok.Pen + "/" + tok.Code)
		if lerr != nil {
			return nil, sanitizeSecretError(rawLink, fmt.Errorf("invalid Pen Lock join token pen/code: %w", lerr))
		}
		resKind := "penlock_group"
		if kind == penlock.JoinInputPenLockSeed {
			resKind = "penlock_invite"
		}
		return &ParsedLink{
			Host:     l.Host,
			Kind:     resKind,
			ForShare: false,
			PenLock:  true,
			HasSeed:  tok.HasSeed(),
		}, nil
	}

	l, err := link.Parse(rawLink)
	if err != nil {
		return nil, sanitizeSecretError(rawLink, err)
	}
	if l.ForShare || l.CodeHint == "s" {
		return nil, errors.New("that is a server link; mobile devices join with a personal, invite, or pen-code link")
	}
	legacyKind := "invite"
	switch {
	case l.DeviceKey != "" || l.CodeHint == "d":
		legacyKind = "device"
	case l.CodeHint == "c":
		legacyKind = "pen_code"
	case l.ShortCode != "" && l.CodeHint == "":
		legacyKind = "code"
	}
	return &ParsedLink{
		Host:     l.Host,
		Kind:     legacyKind,
		ForShare: false,
	}, nil
}
