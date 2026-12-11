package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/galderwood/hogman/core/registrar/internal/registrar"
)

func cliMember(ctx context.Context, s *registrar.Service, a registrar.Actor, sub string, rest []string, flags map[string]string) (bool, error) {
	switch sub {
	case "add":
		if err := checkExactArgs(rest, 1, "member add <handle> [--role owner|admin|member]"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags, "role"); err != nil {
			return true, err
		}
		role := flags["role"]
		if role == "" {
			role = "member"
		}
		m, err := s.AddMember(ctx, a, rest[0], role)
		if err != nil {
			return true, err
		}
		fmt.Printf("added %s (%s)\n", m.Handle, m.Role)
	case "list":
		if err := checkExactArgs(rest, 0, "member list"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		ms, err := s.ListMembers()
		if err != nil {
			return true, err
		}
		rows := make([][]string, 0, len(ms)+1)
		rows = append(rows, []string{"ID", "HANDLE", "ROLE", "STATUS", "INVITED BY", "JOINED"})
		byID := make(map[int64]string, len(ms))
		for _, m := range ms {
			byID[m.ID] = m.Handle
		}
		for _, m := range ms {
			inv := "-"
			if m.InvitedBy != nil {
				inv = byID[*m.InvitedBy]
			}
			rows = append(rows, []string{strconv.FormatInt(m.ID, 10), m.Handle, m.Role, m.Status, inv, ts(m.CreatedAt)})
		}
		table(rows)
	case "suspend":
		if err := need(rest, 1, "member suspend <handle> [reason...]"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		if err := s.Suspend(ctx, a, rest[0], strings.Join(rest[1:], " ")); err != nil {
			return true, err
		}
		fmt.Printf("suspended %s\n", rest[0])
	case "resume":
		if err := checkExactArgs(rest, 1, "member resume <handle>"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		if err := s.Resume(ctx, a, rest[0]); err != nil {
			return true, err
		}
		fmt.Printf("resumed %s\n", rest[0])
	case "kick":
		if err := need(rest, 1, "member kick <handle> [reason...]"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		rep, err := s.Kick(ctx, a, rest[0], strings.Join(rest[1:], " "))
		if err != nil {
			return true, err
		}
		fmt.Printf("removed %s: %d devices deleted, %d keys and %d invites revoked, %d names retired\n",
			rest[0], rep.Devices, rep.Keys, rep.Invites, rep.NamesRetired)
	case "role":
		if err := checkExactArgs(rest, 2, "member role <handle> <role>"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		if err := s.SetRole(ctx, a, rest[0], rest[1]); err != nil {
			return true, err
		}
		fmt.Printf("%s is now %s\n", rest[0], rest[1])
	default:
		return false, nil
	}
	return true, nil
}

func cliInvite(s *registrar.Service, a registrar.Actor, sub string, rest []string, flags map[string]string) (bool, error) {
	switch sub {
	case "create":
		if err := checkExactArgs(rest, 0, "invite create [--role member|admin] [--ttl 168h] [--note text]"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags, "role", "ttl", "note"); err != nil {
			return true, err
		}
		var ttl time.Duration
		if v := flags["ttl"]; v != "" {
			d, err := time.ParseDuration(v)
			if err != nil {
				return true, cliBad("--ttl: %v", err)
			}
			ttl = d
		}
		inv, err := s.MintInvite(a, flags["role"], flags["note"], ttl)
		if err != nil {
			return true, err
		}
		fmt.Printf("invite %d (%s), expires %s\n", inv.ID, inv.Role, ts(inv.ExpiresAt))
		fmt.Printf("code:  %s\n", inv.Code)
		fmt.Printf("token: %s\n", inv.Token)
		fmt.Printf("link:  %s\n", inv.URL)
	case "list":
		if err := checkExactArgs(rest, 0, "invite list"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		invs, err := s.ListInvites(nil)
		if err != nil {
			return true, err
		}
		names, err := handles(s)
		if err != nil {
			return true, err
		}
		rows := make([][]string, 0, len(invs)+1)
		rows = append(rows, []string{"ID", "ROLE", "STATE", "MINTED BY", "REDEEMED BY", "EXPIRES", "NOTE"})
		for _, i := range invs {
			rows = append(rows, []string{strconv.FormatInt(i.ID, 10), i.Role, i.State(),
				nameOr(names, i.MintedBy, "owner@cli"), nameOr(names, i.RedeemedBy, "-"), ts(i.ExpiresAt), i.Note})
		}
		table(rows)
	case "revoke":
		if err := checkExactArgs(rest, 1, "invite revoke <id>"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		id, err := parsePositiveID(rest[0], "invite")
		if err != nil {
			return true, err
		}
		if err := s.RevokeInvite(a, id); err != nil {
			return true, err
		}
		fmt.Printf("revoked invite %d\n", id)
	default:
		return false, nil
	}
	return true, nil
}

func cliDevice(ctx context.Context, s *registrar.Service, a registrar.Actor, sub string, rest []string, flags map[string]string) (bool, error) {
	switch sub {
	case "key":
		if err := checkExactArgs(rest, 2, "device key <handle> personal|server [--ttl 168h] [--replace-open]"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags, "ttl", "replace-open"); err != nil {
			return true, err
		}
		var opts registrar.DeviceKeyOptions
		if v, ok := flags["ttl"]; ok {
			d, err := time.ParseDuration(v)
			if err != nil {
				return true, cliBad("--ttl: %v", err)
			}
			if d <= 0 {
				return true, cliBad("--ttl must be positive")
			}
			opts.TTL = d
		}
		replaceOpen, err := parseBoolFlag(flags, "replace-open")
		if err != nil {
			return true, err
		}
		opts.ReplaceOpen = replaceOpen
		rec, err := s.IssueDeviceCodeRecord(ctx, a, rest[0], rest[1], opts)
		if err != nil {
			return true, err
		}
		fmt.Printf("id:    %d\n", rec.ID)
		fmt.Printf("code:  %s\n", rec.Code)
		fmt.Printf("link:  %s\n", rec.JoinLink)
		fmt.Printf("valid until %s, single use\n", ts(rec.ExpiresAt))
	case "keys":
		if err := checkExactArgs(rest, 0, "device keys [--json]"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags, "json"); err != nil {
			return true, err
		}
		asJSON, err := parseBoolFlag(flags, "json")
		if err != nil {
			return true, err
		}
		keys, err := s.ListAdminOpenDeviceKeys(a)
		if err != nil {
			return true, err
		}
		if asJSON {
			if err := json.NewEncoder(os.Stdout).Encode(keys); err != nil {
				return true, err
			}
			return true, nil
		}
		rows := make([][]string, 0, len(keys)+1)
		rows = append(rows, []string{"ID", "MEMBER", "KIND", "CREATED", "EXPIRES"})
		for _, k := range keys {
			rows = append(rows, []string{strconv.FormatInt(k.ID, 10), k.Member, k.Kind, ts(k.CreatedAt), ts(k.ExpiresAt)})
		}
		table(rows)
	case "cancel":
		if err := checkExactArgs(rest, 1, "device cancel <id>"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		id, err := parsePositiveID(rest[0], "device key")
		if err != nil {
			return true, err
		}
		if err := s.CancelDeviceKey(ctx, a, id); err != nil {
			return true, err
		}
		fmt.Printf("cancelled device key %d\n", id)
	case "list":
		if err := checkExactArgs(rest, 0, "device list"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		ds, err := s.ListLiveDevices()
		if err != nil {
			return true, err
		}
		rows := make([][]string, 0, len(ds)+1)
		rows = append(rows, []string{"ID", "MEMBER", "KIND", "NAME", "IPV4", "JOINED"})
		for _, d := range ds {
			rows = append(rows, []string{strconv.FormatInt(d.ID, 10), d.Member, d.Kind, d.Name, d.IPv4, ts(d.CreatedAt)})
		}
		table(rows)
	case "rm":
		if err := checkExactArgs(rest, 1, "device rm <id>"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		id, err := parsePositiveID(rest[0], "device")
		if err != nil {
			return true, err
		}
		if err := s.RemoveDevice(ctx, a, id); err != nil {
			return true, err
		}
		fmt.Printf("removed device %d\n", id)
	default:
		return false, nil
	}
	return true, nil
}

func cliName(s *registrar.Service, a registrar.Actor, sub string, rest []string, flags map[string]string) (bool, error) {
	switch sub {
	case "list":
		if err := checkExactArgs(rest, 0, "name list"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		ns, err := s.ListNames()
		if err != nil {
			return true, err
		}
		rows := make([][]string, 0, len(ns)+1)
		rows = append(rows, []string{"NAME", "MEMBER", "POINTS AT", "STATE", "NOTE"})
		for _, n := range ns {
			state, at := "active", n.IPv4
			if n.RetiredAt != nil {
				state = "retired"
			}
			if at == "" {
				at = "-"
			}
			rows = append(rows, []string{n.Name + "." + s.Zone(), n.Member, at, state, n.Note})
		}
		table(rows)
	case "claim":
		if err := checkExactArgs(rest, 3, "name claim <handle> <name> <device-id> [--note text]"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags, "note"); err != nil {
			return true, err
		}
		id, err := parsePositiveID(rest[2], "device")
		if err != nil {
			return true, err
		}
		var note *string
		if v, ok := flags["note"]; ok {
			note = &v
		}
		fqdn, _, err := s.Claim(a, rest[0], rest[1], id, note)
		if err != nil {
			return true, err
		}
		fmt.Printf("%s -> device %d\n", fqdn, id)
	case "release":
		if err := checkExactArgs(rest, 1, "name release <name>"); err != nil {
			return true, err
		}
		if err := checkAllowedFlags(flags); err != nil {
			return true, err
		}
		if err := s.Release(a, rest[0]); err != nil {
			return true, err
		}
		fmt.Printf("released %s\n", rest[0])
	default:
		return false, nil
	}
	return true, nil
}
