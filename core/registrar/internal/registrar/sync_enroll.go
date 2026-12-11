package registrar

import (
	"context"
	"errors"
	"fmt"
	"net/netip"

	"github.com/galderwood/hogman/core/registrar/internal/headscale"
	"github.com/galderwood/hogman/core/registrar/internal/store"
)

func (s *Service) reconcilePendingDeletes(ctx context.Context, hsByID map[string]headscale.Node, byNode map[string]*store.Device) (map[string]bool, error) {
	logger := s.loggerOrDefault()
	pendingDel, err := s.st.PendingDeviceDeletes()
	if err != nil {
		return nil, err
	}
	pendingDelByNode := make(map[string]bool, len(pendingDel))
	stillDeferred := make(map[int64]bool)
	for _, d := range pendingDel {
		n, exists := hsByID[d.HSNodeID]
		if !exists {
			if cerr := s.st.ClearDeviceHSDeletePending(d.ID); cerr != nil {
				logger.Warn("sync: clear hs_delete_pending for gone device failed", "device_id", d.ID, "err", cerr)
			}
			continue
		}
		action, reason := verifyPendingDeleteTarget(d, n, byNode[d.HSNodeID])
		switch action {
		case pendingDeleteSkipClear:
			logger.Warn("sync: ALERT skipping pending headscale delete",
				"device_id", d.ID, "hs_node_id", d.HSNodeID, "reason", reason)
			s.st.Audit("registrar", "device.delete_skip", fmt.Sprintf("%s/%s#%d", d.Member, d.Name, d.ID), reason)
			if cerr := s.st.ClearDeviceHSDeletePending(d.ID); cerr != nil {
				logger.Warn("sync: clear hs_delete_pending after skip failed", "device_id", d.ID, "err", cerr)
			}
		case pendingDeleteDefer:
			stillDeferred[d.ID] = true
			s.deferredDelMu.Lock()
			alreadyAlerted := s.deferredPendingDel[d.ID]
			s.deferredDelMu.Unlock()
			if !alreadyAlerted {
				logger.Warn("sync: ALERT deferring pending headscale delete",
					"device_id", d.ID, "hs_node_id", d.HSNodeID, "reason", reason)
			}
			// Only suppress stray enrollment when no live device already owns this node ID.
			if _, isLive := byNode[d.HSNodeID]; !isLive {
				pendingDelByNode[d.HSNodeID] = true
			}
		case pendingDeleteProceed:
			pendingDelByNode[d.HSNodeID] = true
			if derr := s.hs.DeleteNode(ctx, d.HSNodeID); derr != nil {
				logger.Warn("sync: retry headscale delete failed",
					"device_id", d.ID, "hs_node_id", d.HSNodeID, "err", derr)
			} else if cerr := s.st.ClearDeviceHSDeletePending(d.ID); cerr != nil {
				logger.Warn("sync: clear hs_delete_pending failed", "device_id", d.ID, "err", cerr)
			}
		}
	}
	s.deferredDelMu.Lock()
	s.deferredPendingDel = stillDeferred
	s.deferredDelMu.Unlock()
	return pendingDelByNode, nil
}

// reconcileExistingNode updates or retires a known live device row. It returns
// shouldEnroll=true when a drifted device was retired and the same Headscale
// node should immediately be evaluated for fresh enrollment.
func (s *Service) reconcileExistingNode(
	ctx context.Context,
	n headscale.Node,
	d *store.Device,
	m *store.Member,
	v4, v6, name, nNodeKey string,
	nHasNK bool,
	nMachKey string,
	nHasMK bool,
	driftReasons map[string]string,
	byNode map[string]*store.Device,
) (shouldEnroll bool, err error) {
	logger := s.loggerOrDefault()
	if m != nil && m.Status == "removed" {
		s.deleteStray(ctx, n, d, "member removed")
		return false, nil
	}
	if reason, drifted := driftReasons[n.ID]; drifted {
		logger.Warn("sync: ALERT retiring drifted device",
			"hs_node_id", n.ID, "name", d.Name, "device_id", d.ID, "reason", reason)
		if err := s.st.MarkDeviceRemovedAudited(d.ID, &store.AuditRecord{
			Actor:  "registrar",
			Action: "device.gone",
			Target: fmt.Sprintf("%s/%s#%d", d.Member, d.Name, d.ID),
			Detail: reason,
		}); err != nil {
			return false, err
		}
		delete(byNode, n.ID)
		return true, nil
	}
	dMachKey, dHasMK := canonicalMachineKey(d.MachineKey)
	if d.MachineKey != "" && !dHasMK {
		logger.Warn("sync: ALERT unparseable stored machine_key; refusing update",
			"hs_node_id", n.ID, "name", d.Name, "machine_key", d.MachineKey)
		return false, nil
	}
	if dHasMK && !nHasMK {
		logger.Warn("sync: ALERT missing or unparseable machine_key in headscale response; refusing update",
			"hs_node_id", n.ID, "name", d.Name)
		return false, nil
	}
	if d.MachineKey == "" && !nHasMK {
		if !s.missingMKAlerted[n.ID] {
			logger.Warn("sync: ALERT node has no machine_key in headscale or sqlite; direct portal auth will refuse it until headscale provides machineKey",
				"hs_node_id", n.ID, "name", d.Name)
			s.missingMKAlerted[n.ID] = true
		}
	}

	nodeKey := d.NodeKey
	rotatedViaSync := false
	if nHasNK {
		dNodeKey, dHasNK := canonicalNodeKey(d.NodeKey)
		if dHasNK && dNodeKey != nNodeKey {
			rotatedViaSync = true
		}
		nodeKey = nNodeKey
	}
	machineKey := dMachKey
	if machineKey == "" && nHasMK {
		machineKey = nMachKey
	}
	if d.IPv4 != v4 || d.IPv6 != v6 || d.Name != name || d.NodeKey != nodeKey || d.MachineKey != machineKey {
		if err := s.st.UpdateDevice(d.ID, name, v4, v6, nodeKey, machineKey); err != nil {
			return false, err
		}
		if rotatedViaSync {
			s.st.Audit("registrar", "device.key_rotate", fmt.Sprintf("%s/%s#%d", d.Member, d.Name, d.ID), "via sync")
		}
	}
	return false, nil
}

func (s *Service) enrollNewNode(
	ctx context.Context,
	n headscale.Node,
	keys map[string]*store.DeviceKey,
	members map[int64]*store.Member,
	v4, v6, name, nNodeKey, nMachKey string,
) error {
	var k *store.DeviceKey
	if n.PreAuthKey != nil {
		k = keys[n.PreAuthKey.ID]
	}
	if k == nil {
		if !s.orphans[n.ID] {
			s.loggerOrDefault().Warn("node was not enrolled through the registrar; it gets no access",
				"hs_node_id", n.ID, "name", name)
			s.orphans[n.ID] = true
		}
		return nil
	}
	m := members[k.MemberID]
	if m == nil || m.Status != "active" || k.RevokedAt != nil {
		s.deleteStray(ctx, n, nil, "key revoked or member not active")
		return nil
	}
	d := &store.Device{
		MemberID:   k.MemberID,
		Kind:       k.Kind,
		HSNodeID:   n.ID,
		NodeKey:    nNodeKey,
		MachineKey: nMachKey,
		Name:       name,
		IPv4:       v4,
		IPv6:       v6,
	}
	if !nodeMatchesBinding(m, d, &n) {
		s.deleteStray(ctx, n, nil, "node tags or user do not match device key binding")
		_ = s.st.RevokeDeviceKey(k.ID)
		return nil
	}
	baseMaxDevices := s.cfg.MaxDevices
	if k.BypassCap {
		baseMaxDevices = 0
	}
	err := s.st.EnrollDeviceCappedAudited(d, k.ID, baseMaxDevices, func(id int64) store.AuditRecord {
		return store.AuditRecord{
			Actor:  "registrar",
			Action: "device.join",
			Target: fmt.Sprintf("%s/%s#%d", m.Handle, name, id),
			Detail: k.Kind + " " + v4,
		}
	})
	if err != nil {
		if errors.Is(err, store.ErrDeviceAlreadyEnrolled) {
			// Another concurrent sync process already enrolled this live node.
			return nil
		}
		if errors.Is(err, store.ErrDeviceKeyAlreadyRevoked) || errors.Is(err, store.ErrDeviceKeyAlreadyUsed) {
			s.deleteStray(ctx, n, nil, "key revoked or already used")
			return nil
		}
		var mse *store.MemberStatusError
		if errors.As(err, &mse) {
			s.deleteStray(ctx, n, nil, "member not active")
			_ = s.st.RevokeDeviceKey(k.ID)
			return nil
		}
		if errors.Is(err, store.ErrDeviceCapReached) {
			s.deleteStray(ctx, n, nil, "device limit reached")
			// Revoke (not MarkUsed) so HasJoined stays false and a transient
			// DeleteNode failure is automatically retried on subsequent syncs.
			_ = s.st.RevokeDeviceKey(k.ID)
			return nil
		}
		return err
	}
	return nil
}

func (s *Service) retireMissingDevices(live []*store.Device, seen map[string]bool) error {
	for _, d := range live {
		if !seen[d.HSNodeID] {
			if err := s.st.MarkDeviceRemovedAudited(d.ID, &store.AuditRecord{
				Actor:  "registrar",
				Action: "device.gone",
				Target: fmt.Sprintf("%s/%s#%d", d.Member, d.Name, d.ID),
				Detail: "no longer in headscale",
			}); err != nil {
				return err
			}
		}
	}
	return nil
}

func (s *Service) cleanupRemovedMembers(ctx context.Context, allMembers []*store.Member) {
	var removedWithHS []*store.Member
	for _, m := range allMembers {
		if m.Status == "removed" && m.HSUserID != "" {
			removedWithHS = append(removedWithHS, m)
		}
	}
	if len(removedWithHS) == 0 {
		return
	}
	curLive, err := s.st.LiveDevices()
	if err != nil {
		return
	}
	liveByMember := make(map[int64]bool, len(curLive))
	for _, d := range curLive {
		liveByMember[d.MemberID] = true
	}
	for _, m := range removedWithHS {
		if !liveByMember[m.ID] {
			if err := s.hs.DeleteUser(ctx, m.HSUserID); err == nil || headscale.IsNotFound(err) {
				_ = s.st.ClearMemberHSUserID(m.ID)
			}
		}
	}
}

func (s *Service) deleteStray(ctx context.Context, n headscale.Node, d *store.Device, why string) {
	if err := s.hs.DeleteNode(ctx, n.ID); err != nil {
		s.loggerOrDefault().Warn("delete stray headscale node failed", "hs_node_id", n.ID, "reason", why, "err", err)
		return
	}
	if d != nil {
		_ = s.st.MarkDeviceRemoved(d.ID)
	}
	s.st.Audit("registrar", "device.reject", n.ID+" "+n.GivenName, why)
}

func splitIPs(ips []string) (v4, v6 string) {
	for _, raw := range ips {
		a, err := netip.ParseAddr(raw)
		if err != nil {
			continue
		}
		a = a.Unmap()
		if a.Is4() && v4 == "" {
			v4 = a.String()
		} else if a.Is6() && v6 == "" {
			v6 = a.String()
		}
	}
	return
}
