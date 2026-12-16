(function () {
  "use strict";

  const SESSION_STORAGE_KEY = "hogman_dashboard_session_v1";
  const HOME_POLL_MS = 4000;
  const CONNECT_POLL_MS = 2500;
  const SHARE_PROGRESS_MSG = "Issuing HTTPS certificate and publishing… (usually 10–20 seconds)";
  const GAME_SHARE_PROGRESS_MSG = "Creating port share…";
  const PORT_SHARE_NAME_RE = /^[a-z0-9](?:[a-z0-9-]{0,30}[a-z0-9])?$/;
  const VALID_PORT_SHARE_PROTOS = new Set(["tcp", "udp", "tcp+udp"]);
  const RESERVED_PORT_SHARE_NAMES = new Set([
    "home",
    "ns",
    "control",
    "derp",
    "api",
    "gate",
    "www",
    "my",
    "nodes",
    "registrar",
    "search",
    "join",
    "admin",
    "_acme-challenge",
  ]);
  const RESERVED_SITE_NAMES = new Set([
    "home",
    "www",
    "mail",
    "ns",
    "ns1",
    "ns2",
    "api",
    "gate",
    "portal",
    "join",
    "login",
    "auth",
    "my",
    "nodes",
    "admin",
    "registrar",
    "search",
  ]);

  const SAFE_ORIGIN_HOST_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/i;
  const SAFE_TLD_RE = /^[a-z][a-z0-9-]{1,62}$/;
  const UNSAFE_URL_CHARS_RE = /[\s\u0000-\u001f\u007f-\u009f\p{Cf}]/u;
  const DNS_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
  const SAFE_URL_PATH_RE = /^[a-z0-9/_-]*$/i;
  const SAFE_CONNECT_TOKEN_RE = /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\/[a-z0-9_-]+\.[a-z0-9_-]+$/i;
  const SAFE_JOIN_ARG_RE = /^[a-z0-9](?:[a-z0-9.-]*[a-z0-9])?\/[a-z0-9_-]+(?:\.[a-z0-9_-]+)?$/i;
  const SAFE_DEVICE_JOIN_URL_RE = /^https:\/\/[a-z0-9.-]+\/join#[a-z0-9=_-]+$/i;
  const PUBKEY_HEX64_RE = /^[0-9a-f]{64}$/;
  const SUBPEN_SLUG_RE = /^[a-z][a-z0-9-]{0,30}[a-z0-9]$/;
  const RESERVED_SUBPEN_SLUGS = new Set([
    "home",
    "ns",
    "control",
    "derp",
    "api",
    "gate",
    "www",
    "my",
    "nodes",
    "registrar",
    "search",
    "join",
    "admin",
    "hogman",
    "hog",
    "pen",
    "_acme-challenge",
  ]);

  const AUDIT_ACTION_LABELS = Object.assign(Object.create(null), {
    "member.add": "member added",
    "member.role": "role changed",
    "member.suspend": "suspended",
    "member.resume": "resumed",
    "member.kick": "removed",
    "invite.mint": "invite created",
    "invite.revoke": "invite revoked",
    "invite.redeem": "invite redeemed",
    "pen_code.open": "pen code opened",
    "pen_code.rotate": "pen code rotated",
    "pen_code.extend": "pen code extended",
    "pen_code.close": "pen code closed",
    "pen_code.auto_close": "pen code auto-closed",
    "pen_code.redeem": "pen code redeemed",
    "pen_code.revoke_members": "pen code members removed",
    "pen_code.brute_force_alert": "failed pen-code burst",
    "device.key": "device link created",
    "device.key_revoke": "device link cancelled",
    "device_code.redeem": "device link redeemed",
    "device.join": "device joined",
    "device.remove": "device removed",
    "device.gone": "device left",
    "device.reject": "device rejected",
    "name.claim": "site added",
    "name.note": "site note updated",
    "name.release": "site removed",
    "port_share.create": "port share added",
    "port_share.note": "port share note updated",
    "port_share.delete": "port share removed",
    "subpen.create": "sub-pen created",
    "subpen.update": "sub-pen updated",
    "subpen.delete": "sub-pen deleted",
    "subpen.member_add": "added to sub-pen",
    "subpen.member_remove": "removed from sub-pen",
    "subpen.member_role": "sub-pen role changed",
    "acme.eab": "cert fallback issued",
    "pen.delete.token": "delete link created",
    "code_hmac.reconcile": "codes expired after key rotation",
  });

  const state = {
    bearerToken: "",
    csrfToken: "",
    pens: [],
    activeZone: "",
    activeView: "home",
    activeSubPenSlug: "",
    machineReturnView: "home",
    machineReturnSubPen: "",
    overview: null,
    // Sub-pen view & modal state
    subpenEditOpen: false,
    subpenDeleteOpen: false,
    subpenDeleteTarget: "",
    subpenDeleteForce: false,
    subpenDeleteShownShareCount: 0,
    subpenMemberSearch: "",
    subpenPendingForceRemove: null, // { slug, handle, isSelf, activeShares }
    subpenFeedback: null, // { slug, text }
    createSubPenSlugDirty: false,
    createSubPenSelectedMembers: new Set(),
    createSubPenMemberFilter: "",
    createSubPenInFlight: false,
    // Unified cross-pen "My Servers" state
    myServers: [],
    myServersById: new Map(),
    sharesOnlyLinks: Object.create(null), // "<zone>|<node_pubkey_hex>" -> server_id
    myServersLoaded: false,
    myServersError: "",
    myServersReqSeq: 0,
    // Server detail view state
    activeMachine: null, // { primaryZone, consoleFQDN, shortName, displayName, hostname, nodePubKeyHex, removeDeviceID, canManage, online, defaultTargetZone, pens }
    machineOverview: null,
    machineAppsFilter: "known",
    // Inline Connect a server state (Servers view)
    connectOS: "unix",
    connectCode: "",
    connectPanelExpanded: null, // null = automatic based on server count; true/false = user toggle override
    connectBaselinePendingKeys: null,
    connectReqSeq: 0,
    connectGenInFlight: false,
    // Inline Add a device state (Devices view)
    addDeviceToken: "",
    addDeviceLink: "",
    addDeviceShort: "",
    addDeviceCLI: "",
    addDeviceReqSeq: 0,
    // Inline Invite a person state (Members view)
    inviteToken: "",
    inviteCmd: "",
    inviteReqSeq: 0,
    inviteInFlight: false,
    // Activity view state (admin-only, lazily loaded)
    auditEntries: [],
    auditLoadedZone: "",
    auditShown: 25,
    auditReqSeq: 0,
    // Pen delete confirmation state
    penDeleteTarget: "",
    // Folder share modal state
    folderPath: "",
    folderRoot: "",
    folderParent: "",
    folderNameDirty: false,
    folderShareInFlight: false,
    // Port share modal state
    portModalMode: "web",
    portNameDirty: false,
    portShareInFlight: false,
    // Local tunnel UI state (key -> { code, message })
    tunnelErrors: Object.create(null),
    tunnelBusyKeys: new Set(),
    // Dangerous-target 409 confirmation state
    pendingDangerShare: null, // { payload, kind, confirmToken, onSuccess, onReset }
    dangerShareInFlight: false,
    // Port share Pen Lock SAS approval modal state
    pendingApprovePortShare: null,
    approvePortShareInFlight: false,
    // Site & console-site Pen Lock SAS approval modal state
    pendingApproveSite: null,
    approveSiteInFlight: false,
    // Monotonic request guards
    penReqSeq: 0,
    machineReqSeq: 0,
    folderReqSeq: 0,
    // UI interaction guards (prevent auto-poll from clobbering edits/confirmations)
    editingInlineKey: "",
    confirmingRejectKeys: new Set(),
    armedButtons: new Map(),
    pollTimer: null,
    pollInFlight: false,
    reauthPromise: null,
    toastTimer: null,
  };

  const els = {
    penSwitcher: document.getElementById("pen-switcher"),
    penlockPill: document.getElementById("penlock-pill"),
    penlockPillText: document.getElementById("penlock-pill-text"),
    refreshBtn: document.getElementById("refresh-btn"),
    authBanner: document.getElementById("auth-banner"),
    successBanner: document.getElementById("success-banner"),
    toast: document.getElementById("toast"),

    penLoading: document.getElementById("pen-loading"),
    penLoadingText: document.getElementById("pen-loading-text"),
    penUnavailable: document.getElementById("pen-unavailable"),
    penUnavailableTitle: document.getElementById("pen-unavailable-title"),
    penUnavailableBody: document.getElementById("pen-unavailable-body"),
    penUnavailableActions: document.getElementById("pen-unavailable-actions"),

    penWorkspace: document.getElementById("pen-workspace"),
    sidebarNav: document.getElementById("sidebar-nav"),
    navMyServers: document.getElementById("nav-my-servers"),
    navHome: document.getElementById("nav-home"),
    navServers: document.getElementById("nav-servers"),
    navDevices: document.getElementById("nav-devices"),
    navMembers: document.getElementById("nav-members"),
    navActivity: document.getElementById("nav-activity"),
    navSettings: document.getElementById("nav-settings"),
    badgeMyServers: document.getElementById("badge-my-servers"),
    badgeServers: document.getElementById("badge-servers"),
    badgeDevices: document.getElementById("badge-devices"),
    sidebarSubpens: document.getElementById("sidebar-subpens"),
    sidebarSubpenNewBtn: document.getElementById("sidebar-subpen-new-btn"),
    sidebarSubpensList: document.getElementById("sidebar-subpens-list"),
    sidebarSubpenHint: document.getElementById("sidebar-subpen-hint"),

    billingBanner: document.getElementById("billing-banner"),
    nonSignerBanner: document.getElementById("non-signer-banner"),

    viewMyServers: document.getElementById("view-my-servers"),
    viewHome: document.getElementById("view-home"),
    viewSubpen: document.getElementById("view-subpen"),
    viewServers: document.getElementById("view-servers"),
    viewDevices: document.getElementById("view-devices"),
    viewMembers: document.getElementById("view-members"),
    viewActivity: document.getElementById("view-activity"),
    viewSettings: document.getElementById("view-settings"),

    // My Servers view
    myServersError: document.getElementById("my-servers-error"),
    myServersList: document.getElementById("my-servers-list"),

    // Home / Overview view
    homeServersList: document.getElementById("home-servers-list"),
    sitesHeading: document.getElementById("sites-heading"),
    sitesList: document.getElementById("sites-list"),
    homePortSharesSection: document.getElementById("home-port-shares-section"),
    homePortSharesList: document.getElementById("home-port-shares-list"),
    homeSubpensSection: document.getElementById("home-subpens-section"),
    homeSubpenNewBtn: document.getElementById("home-subpen-new-btn"),
    homeSubpensGrid: document.getElementById("home-subpens-grid"),

    // Sub-pen detail view
    subpenBreadcrumbPen: document.getElementById("subpen-breadcrumb-pen"),
    subpenBreadcrumbSlug: document.getElementById("subpen-breadcrumb-slug"),
    subpenTitle: document.getElementById("subpen-title"),
    subpenSlugBadge: document.getElementById("subpen-slug-badge"),
    subpenLockPill: document.getElementById("subpen-lock-pill"),
    subpenRoleBadgeSlot: document.getElementById("subpen-role-badge-slot"),
    subpenDescription: document.getElementById("subpen-description"),
    subpenShareBtn: document.getElementById("subpen-share-btn"),
    subpenEditToggleBtn: document.getElementById("subpen-edit-toggle-btn"),
    subpenEditForm: document.getElementById("subpen-edit-form"),
    subpenEditName: document.getElementById("subpen-edit-name"),
    subpenEditDesc: document.getElementById("subpen-edit-desc"),
    subpenEditError: document.getElementById("subpen-edit-error"),
    subpenEditSaveBtn: document.getElementById("subpen-edit-save-btn"),
    subpenEditCancelBtn: document.getElementById("subpen-edit-cancel-btn"),
    subpenNotMemberCallout: document.getElementById("subpen-not-member-callout"),
    subpenNotMemberText: document.getElementById("subpen-not-member-text"),
    subpenJoinBtn: document.getElementById("subpen-join-btn"),
    subpenSharesHeading: document.getElementById("subpen-shares-heading"),
    subpenSharesSub: document.getElementById("subpen-shares-sub"),
    subpenSharesList: document.getElementById("subpen-shares-list"),
    subpenPortSharesSection: document.getElementById("subpen-port-shares-section"),
    subpenPortSharesSub: document.getElementById("subpen-port-shares-sub"),
    subpenPortSharesList: document.getElementById("subpen-port-shares-list"),
    subpenPeopleHeading: document.getElementById("subpen-people-heading"),
    subpenLeaveBtn: document.getElementById("subpen-leave-btn"),
    subpenPeopleFeedback: document.getElementById("subpen-people-feedback"),
    subpenForceRemoveBox: document.getElementById("subpen-force-remove-box"),
    subpenMembersList: document.getElementById("subpen-members-list"),
    subpenAddMemberWrap: document.getElementById("subpen-add-member-wrap"),
    subpenAddHeading: document.getElementById("subpen-add-heading"),
    subpenAddNonSignerNote: document.getElementById("subpen-add-nonsigner-note"),
    subpenMemberSearchWrap: document.getElementById("subpen-member-search-wrap"),
    subpenMemberSearch: document.getElementById("subpen-member-search"),
    subpenAddPicker: document.getElementById("subpen-add-picker"),
    subpenAddError: document.getElementById("subpen-add-error"),
    subpenPeopleFooter: document.getElementById("subpen-people-footer"),
    subpenDeleteSection: document.getElementById("subpen-delete-section"),
    subpenDeleteHeading: document.getElementById("subpen-delete-heading"),
    subpenDeleteLead: document.getElementById("subpen-delete-lead"),
    subpenDeleteBullets: document.getElementById("subpen-delete-bullets"),
    subpenDeleteOpenRow: document.getElementById("subpen-delete-open-row"),
    subpenDeleteOpenBtn: document.getElementById("subpen-delete-open-btn"),
    subpenDeleteForm: document.getElementById("subpen-delete-form"),
    subpenDeleteLabel: document.getElementById("subpen-delete-label"),
    subpenDeleteInput: document.getElementById("subpen-delete-input"),
    subpenDeleteError: document.getElementById("subpen-delete-error"),
    subpenDeleteSubmitBtn: document.getElementById("subpen-delete-submit-btn"),
    subpenDeleteCancelBtn: document.getElementById("subpen-delete-cancel-btn"),

    // Servers view
    serversApprovedBanner: document.getElementById("servers-approved-banner"),
    serversPendingSection: document.getElementById("servers-pending-section"),
    serversPendingCount: document.getElementById("servers-pending-count"),
    serversPendingList: document.getElementById("servers-pending-list"),
    connectServerToggle: document.getElementById("connect-server-toggle"),
    connectServerBody: document.getElementById("connect-server-body"),
    connectOsUnix: document.getElementById("connect-os-unix"),
    connectOsWin: document.getElementById("connect-os-win"),
    connectInstallHint: document.getElementById("connect-install-hint"),
    connectDlGrid: document.getElementById("connect-dl-grid"),
    connectInstallCmdBox: document.getElementById("connect-install-cmd-box"),
    connectInstallCmd: document.getElementById("connect-install-cmd"),
    connectInstallCopy: document.getElementById("connect-install-copy"),
    connectRunHint: document.getElementById("connect-run-hint"),
    connectNonSignerNote: document.getElementById("connect-nonsigner-note"),
    connectCodeControls: document.getElementById("connect-code-controls"),
    connectGenCodeBtn: document.getElementById("connect-gen-code-btn"),
    connectCodeExpiry: document.getElementById("connect-code-expiry"),
    connectCodeError: document.getElementById("connect-code-error"),
    connectCodeBox: document.getElementById("connect-code-box"),
    connectCodeLabel: document.getElementById("connect-code-label"),
    connectCodeValue: document.getElementById("connect-code-value"),
    connectCodeCopy: document.getElementById("connect-code-copy"),
    connectListeningRow: document.getElementById("connect-listening-row"),
    serversList: document.getElementById("servers-list"),

    // Devices view
    devicesPendingSection: document.getElementById("devices-pending-section"),
    devicesPendingCount: document.getElementById("devices-pending-count"),
    devicesPendingList: document.getElementById("devices-pending-list"),
    addDeviceBtn: document.getElementById("add-device-btn"),
    addDeviceLoading: document.getElementById("add-device-loading"),
    addDeviceError: document.getElementById("add-device-error"),
    addDeviceResult: document.getElementById("add-device-result"),
    addDeviceLinkBox: document.getElementById("add-device-link-box"),
    addDeviceLinkValue: document.getElementById("add-device-link-value"),
    addDeviceLinkCopy: document.getElementById("add-device-link-copy"),
    addDeviceExpiry: document.getElementById("add-device-expiry"),
    addDeviceShortBox: document.getElementById("add-device-short-box"),
    addDeviceShortLabel: document.getElementById("add-device-short-label"),
    addDeviceShortValue: document.getElementById("add-device-short-value"),
    addDeviceShortCopy: document.getElementById("add-device-short-copy"),
    addDeviceCliBox: document.getElementById("add-device-cli-box"),
    addDeviceCliValue: document.getElementById("add-device-cli-value"),
    addDeviceCliCopy: document.getElementById("add-device-cli-copy"),
    addDevicePenLockNote: document.getElementById("add-device-penlock-note"),
    devicesList: document.getElementById("devices-list"),

    // Members view
    inviteNonSignerNote: document.getElementById("invite-nonsigner-note"),
    inviteForm: document.getElementById("invite-form"),
    inviteHandle: document.getElementById("invite-handle"),
    inviteRole: document.getElementById("invite-role"),
    inviteSubmitBtn: document.getElementById("invite-submit-btn"),
    inviteError: document.getElementById("invite-error"),
    inviteResultBox: document.getElementById("invite-result-box"),
    inviteResultLabel: document.getElementById("invite-result-label"),
    inviteCmdValue: document.getElementById("invite-cmd-value"),
    inviteCmdCopy: document.getElementById("invite-cmd-copy"),
    inviteTokenCopy: document.getElementById("invite-token-copy"),
    membersList: document.getElementById("members-list"),

    // Activity view
    activityCount: document.getElementById("activity-count"),
    activityRefreshBtn: document.getElementById("activity-refresh-btn"),
    activityError: document.getElementById("activity-error"),
    activityList: document.getElementById("activity-list"),
    activityMoreRow: document.getElementById("activity-more-row"),
    activityMoreBtn: document.getElementById("activity-more-btn"),

    // Settings view
    settingsAccountSlot: document.getElementById("settings-account-slot"),
    settingsBody: document.getElementById("settings-body"),
    penDeleteSection: document.getElementById("pen-delete-section"),
    penDeleteLead: document.getElementById("pen-delete-lead"),
    penDeleteBullets: document.getElementById("pen-delete-bullets"),
    penDeleteOpenRow: document.getElementById("pen-delete-open-row"),
    penDeleteOpenBtn: document.getElementById("pen-delete-open-btn"),
    penDeleteForm: document.getElementById("pen-delete-form"),
    penDeleteLabel: document.getElementById("pen-delete-label"),
    penDeleteInput: document.getElementById("pen-delete-input"),
    penDeleteError: document.getElementById("pen-delete-error"),
    penDeleteSubmitBtn: document.getElementById("pen-delete-submit-btn"),
    penDeleteCancelBtn: document.getElementById("pen-delete-cancel-btn"),

    // Server detail view
    machineDetailView: document.getElementById("machine-detail-view"),
    machineBackBtn: document.getElementById("machine-back-btn"),
    machineDetailName: document.getElementById("machine-detail-name"),
    machineDetailStatus: document.getElementById("machine-detail-status"),
    machineDetailMeta: document.getElementById("machine-detail-meta"),
    machineDetailPens: document.getElementById("machine-detail-pens"),
    machineRenameBtn: document.getElementById("machine-rename-btn"),
    machineRefreshBtn: document.getElementById("machine-refresh-btn"),
    machineRenameForm: document.getElementById("machine-rename-form"),
    machineRenameInput: document.getElementById("machine-rename-input"),
    machineRenameSave: document.getElementById("machine-rename-save"),
    machineRenameCancel: document.getElementById("machine-rename-cancel"),
    machineDetailError: document.getElementById("machine-detail-error"),
    machineShareFolderBtn: document.getElementById("machine-share-folder-btn"),
    machineSharePortBtn: document.getElementById("machine-share-port-btn"),
    machineSharesList: document.getElementById("machine-shares-list"),
    machineAppsFilter: document.getElementById("machine-apps-filter"),
    machineFilterKnown: document.getElementById("machine-filter-known"),
    machineFilterAll: document.getElementById("machine-filter-all"),
    machineAppsList: document.getElementById("machine-apps-list"),

    // Folder share modal
    folderModal: document.getElementById("folder-modal"),
    folderModalClose: document.getElementById("folder-modal-close"),
    folderShareForm: document.getElementById("folder-share-form"),
    folderShortcuts: document.getElementById("folder-shortcuts"),
    folderUpBtn: document.getElementById("folder-up-btn"),
    folderPathInput: document.getElementById("folder-path-input"),
    folderGoBtn: document.getElementById("folder-go-btn"),
    folderStatusText: document.getElementById("folder-status-text"),
    folderFileCount: document.getElementById("folder-file-count"),
    folderBrowseError: document.getElementById("folder-browse-error"),
    folderList: document.getElementById("folder-list"),
    shareFolderPenField: document.getElementById("share-folder-pen-field"),
    shareFolderPenLabel: document.getElementById("share-folder-pen-label"),
    shareFolderPen: document.getElementById("share-folder-pen"),
    folderSiteName: document.getElementById("folder-site-name"),
    folderUrlPreview: document.getElementById("folder-url-preview"),
    folderSiteNote: document.getElementById("folder-site-note"),
    folderShareError: document.getElementById("folder-share-error"),
    folderShareStatus: document.getElementById("folder-share-status"),
    folderShareStatusText: document.getElementById("folder-share-status-text"),
    folderCancelBtn: document.getElementById("folder-cancel-btn"),
    folderSubmitBtn: document.getElementById("folder-submit-btn"),

    // Port share modal
    portModal: document.getElementById("port-modal"),
    portModalClose: document.getElementById("port-modal-close"),
    portShareForm: document.getElementById("port-share-form"),
    portModeWeb: document.getElementById("port-mode-web"),
    portModeGame: document.getElementById("port-mode-game"),
    portWebTargetField: document.getElementById("port-web-target-field"),
    portTargetInput: document.getElementById("port-target-input"),
    portGameFields: document.getElementById("port-game-fields"),
    portGameSuggestionsField: document.getElementById("port-game-suggestions-field"),
    portGameSuggestions: document.getElementById("port-game-suggestions"),
    portGameProto: document.getElementById("port-game-proto"),
    portGamePorts: document.getElementById("port-game-ports"),
    portGameFragmentedRow: document.getElementById("port-game-fragmented-row"),
    portGameFragmented: document.getElementById("port-game-fragmented"),
    sharePortPenField: document.getElementById("share-port-pen-field"),
    sharePortPenLabel: document.getElementById("share-port-pen-label"),
    sharePortPen: document.getElementById("share-port-pen"),
    portSiteNameLabel: document.getElementById("port-site-name-label"),
    portSiteName: document.getElementById("port-site-name"),
    portUrlPreview: document.getElementById("port-url-preview"),
    portSiteNote: document.getElementById("port-site-note"),
    portShareError: document.getElementById("port-share-error"),
    portShareStatus: document.getElementById("port-share-status"),
    portShareStatusText: document.getElementById("port-share-status-text"),
    portCancelBtn: document.getElementById("port-cancel-btn"),
    portSubmitBtn: document.getElementById("port-submit-btn"),

    // Dangerous target confirmation modal (HTTP 409)
    dangerConfirmModal: document.getElementById("danger-confirm-modal"),
    dangerConfirmClose: document.getElementById("danger-confirm-close"),
    dangerConfirmReason: document.getElementById("danger-confirm-reason"),
    dangerConfirmHint: document.getElementById("danger-confirm-hint"),
    dangerConfirmError: document.getElementById("danger-confirm-error"),
    dangerConfirmStatus: document.getElementById("danger-confirm-status"),
    dangerConfirmStatusText: document.getElementById("danger-confirm-status-text"),
    dangerConfirmCancel: document.getElementById("danger-confirm-cancel"),
    dangerConfirmSubmit: document.getElementById("danger-confirm-submit"),

    // Create sub-pen modal
    createSubpenModal: document.getElementById("create-subpen-modal"),
    createSubpenClose: document.getElementById("create-subpen-close"),
    createSubpenForm: document.getElementById("create-subpen-form"),
    createSubpenName: document.getElementById("create-subpen-name"),
    createSubpenSlug: document.getElementById("create-subpen-slug"),
    createSubpenUrlPreview: document.getElementById("create-subpen-url-preview"),
    createSubpenDesc: document.getElementById("create-subpen-desc"),
    createSubpenMembersField: document.getElementById("create-subpen-members-field"),
    createSubpenMemberFilterWrap: document.getElementById("create-subpen-member-filter-wrap"),
    createSubpenMemberFilter: document.getElementById("create-subpen-member-filter"),
    createSubpenMembersPicker: document.getElementById("create-subpen-members-picker"),
    createSubpenError: document.getElementById("create-subpen-error"),
    createSubpenCancel: document.getElementById("create-subpen-cancel"),
    createSubpenSubmit: document.getElementById("create-subpen-submit"),

    // Port share Pen Lock SAS approval modal
    approvePortShareModal: document.getElementById("approve-port-share-modal"),
    approvePSModalClose: document.getElementById("approve-ps-modal-close"),
    approvePortShareForm: document.getElementById("approve-port-share-form"),
    approvePSName: document.getElementById("approve-ps-name"),
    approvePSScope: document.getElementById("approve-ps-scope"),
    approvePSTarget: document.getElementById("approve-ps-target"),
    approvePSServer: document.getElementById("approve-ps-server"),
    approvePSSASInput: document.getElementById("approve-ps-sas-input"),
    approvePSConfirmPortWrap: document.getElementById("approve-ps-confirm-port-wrap"),
    approvePSConfirmPortReason: document.getElementById("approve-ps-confirm-port-reason"),
    approvePSConfirmPort: document.getElementById("approve-ps-confirm-port"),
    approvePSRebindWrap: document.getElementById("approve-ps-rebind-wrap"),
    approvePSRebind: document.getElementById("approve-ps-rebind"),
    approvePSError: document.getElementById("approve-ps-error"),
    approvePSCancel: document.getElementById("approve-ps-cancel"),
    approvePSSubmit: document.getElementById("approve-ps-submit"),

    // Site Pen Lock SAS approval modal
    approveSiteModal: document.getElementById("approve-site-modal"),
    approveSiteModalClose: document.getElementById("approve-site-modal-close"),
    approveSiteForm: document.getElementById("approve-site-form"),
    approveSiteFQDN: document.getElementById("approve-site-fqdn"),
    approveSiteServer: document.getElementById("approve-site-server"),
    approveSiteSASInput: document.getElementById("approve-site-sas-input"),
    approveSiteError: document.getElementById("approve-site-error"),
    approveSiteCancel: document.getElementById("approve-site-cancel"),
    approveSiteSubmit: document.getElementById("approve-site-submit"),
  };

  // --- Safe DOM & Formatting Helpers ---

  function el(tag, className, text) {
    const node = document.createElement(tag);
    if (className) node.className = className;
    if (text !== undefined && text !== null) node.textContent = String(text);
    return node;
  }

  function isSafePublicHost(rawHost) {
    const host = String(rawHost || "").trim().toLowerCase();
    if (!host || host.length > 253) return false;
    const labels = host.split(".");
    if (labels.length < 2) return false;
    if (!labels.every((lbl) => DNS_LABEL_RE.test(lbl))) return false;
    return SAFE_TLD_RE.test(labels[labels.length - 1]);
  }

  function safeHttpsURL(raw) {
    if (typeof raw !== "string" || !raw) return null;
    if (UNSAFE_URL_CHARS_RE.test(raw)) return null;
    if (!/^https:\/\//i.test(raw)) return null;
    const rest = raw.slice("https://".length);
    const authEnd = rest.search(/[/?#]/);
    const authority = authEnd === -1 ? rest : rest.slice(0, authEnd);
    if (!authority || authority.includes("@") || authority.includes("\\")) return null;
    try {
      const parsed = new URL(raw);
      if (parsed.protocol !== "https:") return null;
      if (parsed.username || parsed.password) return null;
      if (!isSafePublicHost(parsed.hostname)) return null;
      return parsed.href;
    } catch (_err) {
      return null;
    }
  }

  function isSafeHttpsURL(raw) {
    return Boolean(safeHttpsURL(raw));
  }

  function safePenSiteURL(rawFQDN, activeZone) {
    const zone = String(activeZone || "").trim().toLowerCase().replace(/\.$/, "");
    const fqdn = String(rawFQDN || "").trim().toLowerCase().replace(/\.$/, "");
    if (!zone || !fqdn || !SAFE_ORIGIN_HOST_RE.test(zone)) return null;
    if (!fqdn.endsWith("." + zone)) return null;
    const prefix = fqdn.slice(0, fqdn.length - zone.length - 1);
    if (!prefix) return null;
    const labels = prefix.split(".");
    if (!labels.every((lbl) => DNS_LABEL_RE.test(lbl))) return null;
    return safeHttpsURL("https://" + fqdn);
  }

  function makeSafeHttpsLink(className, text, rawURL, downloadAs) {
    const safe = safeHttpsURL(rawURL);
    if (!safe) return null;
    const a = el("a", className, text);
    a.href = safe;
    a.rel = "noopener noreferrer";
    if (downloadAs) {
      a.setAttribute("download", downloadAs);
    } else {
      a.target = "_blank";
    }
    return a;
  }

  function makeBadge(kind, text, withDot) {
    const b = el("span", "badge badge-" + kind);
    if (withDot) b.appendChild(el("span", "dot"));
    b.appendChild(document.createTextNode(text));
    return b;
  }

  function shortPenLabel(zone) {
    const z = String(zone || "").trim().toLowerCase();
    const dot = z.indexOf(".");
    return dot > 0 ? z.slice(0, dot) : z;
  }

  function shortNameFromFQDN(fqdn, zone) {
    const f = String(fqdn || "").trim().toLowerCase().replace(/\.$/, "");
    const z = String(zone || "").trim().toLowerCase().replace(/\.$/, "");
    if (!f) return "";
    if (z && f.endsWith("." + z)) {
      return f.slice(0, f.length - z.length - 1);
    }
    const dot = f.indexOf(".");
    return dot > 0 ? f.slice(0, dot) : f;
  }

  function suggestSiteNameFromPath(rawPath) {
    const trimmed = String(rawPath || "").trim().replace(/[\\/]+$/, "");
    if (!trimmed) return "";
    const parts = trimmed.split(/[\\/]+/).filter(Boolean);
    if (!parts.length) return "";
    const last = parts[parts.length - 1];
    if (/^[A-Za-z]:$/.test(last)) return "";
    const clean = last
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, "-")
      .replace(/-+/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 63)
      .replace(/-+$/, "");
    if (!clean || RESERVED_SITE_NAMES.has(clean)) return "files";
    return clean;
  }

  function suggestSubPenSlug(rawName) {
    return String(rawName || "")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9-]+/g, "-")
      .replace(/-+/g, "-")
      .replace(/^[^a-z]+/, "")
      .slice(0, 32)
      .replace(/-+$/, "");
  }

  function isReservedSubPenSlug(slug) {
    const s = String(slug || "").trim().toLowerCase();
    if (!s) return false;
    return RESERVED_SUBPEN_SLUGS.has(s) || /^ns[0-9]+$/.test(s) || s.startsWith("admin-");
  }

  function validateSubPenSlugClient(slug) {
    const s = String(slug || "").trim().toLowerCase();
    if (!s) return "Enter a sub-pen slug.";
    if (!SUBPEN_SLUG_RE.test(s)) {
      return "Use 2–32 lowercase letters, numbers, and dashes, starting with a letter and ending with a letter or number.";
    }
    if (isReservedSubPenSlug(s)) {
      return '"' + s + '" is reserved and cannot be used as a sub-pen slug.';
    }
    return "";
  }

  function validatePortShareNameClient(name) {
    const s = String(name || "").trim().toLowerCase();
    if (!s) return "Enter a share name.";
    if (!PORT_SHARE_NAME_RE.test(s)) {
      return "Use 1–32 lowercase letters, numbers, and dashes without leading or trailing dashes.";
    }
    if (
      RESERVED_PORT_SHARE_NAMES.has(s) ||
      /^ns[0-9]*$/.test(s) ||
      s.startsWith("xn--") ||
      s.startsWith("admin-")
    ) {
      return '"' + s + '" is reserved and cannot be used as a share name.';
    }
    return "";
  }

  function isValidPortShareNameForScope(subpen, name) {
    const s = String(name || "").trim().toLowerCase();
    if (!s || s.startsWith(".") || s.endsWith(".")) return false;
    const labels = s.split(".");
    if (subpen) {
      if (labels.length !== 1) return false;
      return !validatePortShareNameClient(labels[0]);
    }
    if (labels.length < 1 || labels.length > 2) return false;
    if (validatePortShareNameClient(labels[0])) return false;
    if (labels.length === 2) {
      const handle = labels[1];
      if (!SUBPEN_SLUG_RE.test(handle)) return false;
      if (
        RESERVED_PORT_SHARE_NAMES.has(handle) ||
        /^ns[0-9]*$/.test(handle) ||
        handle.startsWith("xn--") ||
        handle.startsWith("admin-")
      ) {
        return false;
      }
    }
    return true;
  }

  function portShareKey(subpen, name) {
    const sp = String(subpen || "").trim().toLowerCase();
    const nm = String(name || "").trim().toLowerCase();
    return sp ? sp + "/" + nm : nm;
  }

  function formatPortRange(ports) {
    if (!Array.isArray(ports) || !ports.length) return "";
    if (ports.length === 1) return String(ports[0]);
    let contiguous = true;
    for (let i = 1; i < ports.length; i++) {
      if (ports[i] !== ports[i - 1] + 1) {
        contiguous = false;
        break;
      }
    }
    if (contiguous) return ports[0] + "-" + ports[ports.length - 1];
    return ports.join(",");
  }

  function formatProtoBadge(proto, ports) {
    const p = String(proto || "").trim().toUpperCase();
    const range = formatPortRange(ports);
    return range ? p + " " + range : p;
  }

  function parseGamePortsInput(raw) {
    const s = String(raw || "").trim();
    if (!s) return { ports: [], error: "Enter a port number (1024–65535) or contiguous range (e.g. 2456-2457)." };
    const dashIdx = s.indexOf("-");
    if (dashIdx >= 0) {
      if (s.indexOf("-", dashIdx + 1) >= 0) {
        return { ports: [], error: "Enter a single port or one contiguous range like 2456-2457." };
      }
      const startStr = s.slice(0, dashIdx).trim();
      const endStr = s.slice(dashIdx + 1).trim();
      if (!/^[1-9][0-9]{3,4}$/.test(startStr) || !/^[1-9][0-9]{3,4}$/.test(endStr)) {
        return { ports: [], error: "Ports must be numbers between 1024 and 65535." };
      }
      const start = Number(startStr);
      const end = Number(endStr);
      if (start < 1024 || start > 65535 || end < 1024 || end > 65535) {
        return { ports: [], error: "Ports must be between 1024 and 65535." };
      }
      if (end < start) {
        return { ports: [], error: "End port must be greater than or equal to start port." };
      }
      const count = end - start + 1;
      if (count > 4) {
        return { ports: [], error: "Port ranges are limited to 4 contiguous ports." };
      }
      const out = [];
      for (let p = start; p <= end; p++) out.push(p);
      return { ports: out, error: "" };
    }
    if (!/^[1-9][0-9]{3,4}$/.test(s)) {
      return { ports: [], error: "Port must be a number between 1024 and 65535." };
    }
    const p = Number(s);
    if (p < 1024 || p > 65535) {
      return { ports: [], error: "Port must be between 1024 and 65535." };
    }
    return { ports: [p], error: "" };
  }

  function formatPlatform(raw) {
    const p = String(raw || "").trim().toLowerCase();
    switch (p) {
      case "windows/amd64":
        return "Windows (x64)";
      case "windows/arm64":
        return "Windows (ARM64)";
      case "darwin/arm64":
        return "Mac (Apple Silicon)";
      case "darwin/amd64":
        return "Mac (Intel)";
      case "linux/amd64":
        return "Linux (x64)";
      case "linux/arm64":
        return "Linux (ARM64)";
      default:
        return raw || "";
    }
  }

  function formatRelativeTime(value) {
    if (!value) return "";
    let unixSec = 0;
    if (typeof value === "number" && Number.isFinite(value)) {
      unixSec = value > 1e12 ? Math.floor(value / 1000) : Math.floor(value);
    } else if (typeof value === "string") {
      const ms = Date.parse(value);
      if (Number.isNaN(ms)) return value;
      unixSec = Math.floor(ms / 1000);
    } else {
      return "";
    }
    const diff = Math.max(0, Math.floor(Date.now() / 1000) - unixSec);
    if (diff < 60) return "Just now";
    if (diff < 3600) {
      const m = Math.floor(diff / 60);
      return m + (m === 1 ? " minute ago" : " minutes ago");
    }
    if (diff < 86400) {
      const h = Math.floor(diff / 3600);
      return h + (h === 1 ? " hour ago" : " hours ago");
    }
    const d = Math.floor(diff / 86400);
    return d + (d === 1 ? " day ago" : " days ago");
  }

  function formatExpiresIn(unixSec) {
    if (!unixSec || typeof unixSec !== "number") return "";
    const left = unixSec - Math.floor(Date.now() / 1000);
    if (left <= 0) return "Expired — generate a fresh code";
    if (left < 120) return "Expires in about 1 minute";
    if (left < 3600) return "Expires in " + Math.ceil(left / 60) + " minutes";
    return "Expires in " + Math.ceil(left / 3600) + " hours";
  }

  function pad2(n) {
    return String(n).padStart(2, "0");
  }

  function formatUTCDate(value) {
    if (!value) return "";
    const d = value instanceof Date ? value : new Date(value);
    if (Number.isNaN(d.getTime())) return "";
    return d.getUTCFullYear() + "-" + pad2(d.getUTCMonth() + 1) + "-" + pad2(d.getUTCDate());
  }

  function formatUTCTime(value) {
    if (!value) return "";
    const d = value instanceof Date ? value : new Date(value);
    if (Number.isNaN(d.getTime())) return "";
    return pad2(d.getUTCHours()) + ":" + pad2(d.getUTCMinutes());
  }

  function formatTimestamp(unixSec) {
    const n = Number(unixSec);
    if (!Number.isFinite(n) || n <= 0) return "";
    const d = new Date(n * 1000);
    if (Number.isNaN(d.getTime())) return "";
    return d.toLocaleString(undefined, {
      month: "short",
      day: "numeric",
      hour: "numeric",
      minute: "2-digit",
      timeZoneName: "short",
    });
  }

  function formatAuditDetail(detail) {
    return String(detail || "").replace(
      /\b(expires_at|closed_at|paid_until|grace_until)=(\d{9,12})\b/g,
      (match, key, secs) => {
        const formatted = formatTimestamp(Number(secs));
        if (!formatted) return match;
        const label = key === "expires_at" ? "expires" : key.replace(/_/g, " ");
        return label + " " + formatted;
      }
    );
  }

  function showToast(msg, opts) {
    const o = opts || {};
    els.toast.replaceChildren();
    els.toast.appendChild(document.createTextNode(msg));
    if (o.linkText && o.linkUrl) {
      const a = makeSafeHttpsLink("", o.linkText, o.linkUrl);
      if (a) els.toast.appendChild(a);
    }
    els.toast.classList.toggle("toast-error", !!o.isError);
    els.toast.hidden = false;
    if (state.toastTimer) clearTimeout(state.toastTimer);
    state.toastTimer = setTimeout(() => {
      els.toast.hidden = true;
    }, o.durationMs || 6500);
  }

  function renderGreenActionBanner(targetEl, text, actionLabel, onAction) {
    targetEl.replaceChildren();
    targetEl.appendChild(el("span", "", text));
    const actions = el("div", "panel-actions");
    if (actionLabel && typeof onAction === "function") {
      const actBtn = el("button", "btn btn-primary btn-sm", actionLabel);
      actBtn.type = "button";
      actBtn.addEventListener("click", () => {
        targetEl.hidden = true;
        onAction();
      });
      actions.appendChild(actBtn);
    }
    const dismiss = el("button", "btn btn-secondary btn-sm", "Dismiss");
    dismiss.type = "button";
    dismiss.addEventListener("click", () => {
      targetEl.hidden = true;
    });
    actions.appendChild(dismiss);
    targetEl.appendChild(actions);
    targetEl.hidden = false;
  }

  function showSuccessBanner(text, actionLabel, onAction) {
    renderGreenActionBanner(els.successBanner, text, actionLabel, onAction);
  }

  function showServersApprovedBanner(displayName, targetMachine, warnings) {
    const msg = warnings && warnings.length
      ? displayName + " is approved and connected. Note: " + warnings.join(" ")
      : displayName + " is now approved and connected.";
    renderGreenActionBanner(
      els.serversApprovedBanner,
      msg,
      targetMachine ? "Open & share files →" : "",
      targetMachine ? () => openMachineDetail(targetMachine) : null
    );
  }

  async function copyText(text, btn, idleLabel) {
    if (!text) return;
    const orig = idleLabel || btn.textContent;
    try {
      await navigator.clipboard.writeText(text);
      if (btn) {
        btn.textContent = "Copied";
        setTimeout(() => {
          btn.textContent = orig;
        }, 1800);
      }
    } catch (_err) {
      showToast("Could not copy automatically. Please select and copy the text.", { isError: true });
    }
  }

  function clearArmedButtons() {
    state.armedButtons.forEach((entry) => {
      clearTimeout(entry.timer);
    });
    state.armedButtons.clear();
  }

  function pressTwice(key, btn, armedLabel) {
    const existing = state.armedButtons.get(key);
    if (existing) {
      clearTimeout(existing.timer);
      state.armedButtons.delete(key);
      btn.classList.remove("btn-danger-armed");
      return true;
    }
    const origLabel = btn.textContent;
    btn.textContent = armedLabel;
    btn.classList.add("btn-danger-armed");
    const timer = setTimeout(() => {
      state.armedButtons.delete(key);
      btn.textContent = origLabel;
      btn.classList.remove("btn-danger-armed");
    }, 5000);
    state.armedButtons.set(key, { timer, btn, origLabel });
    return false;
  }

  // --- Auth & API Transport ---

  function extractHashLaunchToken() {
    const raw = window.location.hash || "";
    if (!raw.startsWith("#")) return "";
    const params = new URLSearchParams(raw.slice(1));
    const tok = (params.get("t") || "").trim();
    if (tok) {
      try {
        window.history.replaceState(null, "", window.location.pathname + window.location.search);
      } catch (_err) {
        window.location.hash = "";
      }
    }
    return tok;
  }

  function loadStoredSession() {
    try {
      const raw = window.sessionStorage.getItem(SESSION_STORAGE_KEY);
      if (!raw) return null;
      const parsed = JSON.parse(raw);
      if (parsed && parsed.bearer_token && parsed.csrf_token) return parsed;
    } catch (_err) {
      return null;
    }
    return null;
  }

  function saveStoredSession(bearerToken, csrfToken) {
    try {
      window.sessionStorage.setItem(
        SESSION_STORAGE_KEY,
        JSON.stringify({ bearer_token: bearerToken, csrf_token: csrfToken })
      );
    } catch (_err) {
      // Keep tokens strictly in memory if sessionStorage is unavailable.
    }
  }

  function clearStoredSession() {
    state.bearerToken = "";
    state.csrfToken = "";
    try {
      window.sessionStorage.removeItem(SESSION_STORAGE_KEY);
    } catch (_err) {
      // Ignore cleanup error.
    }
  }

  function isEmbeddedHTTPS() {
    return window.location.protocol === "https:";
  }

  async function exchangeLaunchToken(launchToken) {
    const res = await fetch("/api/auth", {
      method: "POST",
      credentials: "omit",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ token: launchToken }),
    });
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      throw new Error(data.error || "Could not sign in (" + res.status + ")");
    }
    state.bearerToken = data.bearer_token || "";
    state.csrfToken = data.csrf_token || "";
    if (!state.bearerToken || !state.csrfToken) {
      throw new Error("Dashboard sign-in returned an incomplete session.");
    }
    saveStoredSession(state.bearerToken, state.csrfToken);
  }

  async function establishEmbeddedSession() {
    if (state.reauthPromise) {
      return state.reauthPromise;
    }
    state.reauthPromise = (async () => {
      const res = await fetch("/api/auth", {
        method: "POST",
        credentials: "omit",
        headers: { "Content-Type": "application/json" },
        body: "{}",
      });
      const data = await res.json().catch(() => ({}));
      if (!res.ok) {
        throw new Error(data.error || "Could not sign in (" + res.status + ")");
      }
      const bearer = data.bearer_token || "";
      const csrf = data.csrf_token || "";
      if (!bearer || !csrf) {
        throw new Error("Dashboard sign-in returned an incomplete session.");
      }
      state.bearerToken = bearer;
      state.csrfToken = csrf;
      saveStoredSession(bearer, csrf);
    })().finally(() => {
      state.reauthPromise = null;
    });
    return state.reauthPromise;
  }

  function authHeaders(isPost) {
    const headers = {};
    if (isPost) headers["Content-Type"] = "application/json";
    if (state.bearerToken) headers["Authorization"] = "Bearer " + state.bearerToken;
    if (state.csrfToken) headers["X-Hogman-CSRF"] = state.csrfToken;
    return headers;
  }

  async function apiRequest(method, path, body, hasRetriedAuth) {
    const usedBearer = state.bearerToken;
    const opts = {
      method: method,
      credentials: "omit",
      headers: authHeaders(method !== "GET"),
    };
    if (method !== "GET" && body !== undefined) {
      opts.body = JSON.stringify(body);
    }
    const res = await fetch(path, opts);
    const data = await res.json().catch(() => ({}));
    if (!res.ok) {
      if (res.status === 401) {
        if (isEmbeddedHTTPS() && !hasRetriedAuth) {
          if (!state.bearerToken || state.bearerToken === usedBearer) {
            clearStoredSession();
            try {
              await establishEmbeddedSession();
            } catch (reauthErr) {
              showAuthError("Your dashboard session expired and could not be renewed. Reload this page to reconnect.");
              const err = new Error(reauthErr.message || "Could not renew session");
              err.status = 401;
              err.data = {};
              throw err;
            }
          }
          return apiRequest(method, path, body, true);
        }
        clearStoredSession();
        if (isEmbeddedHTTPS()) {
          showAuthError("Your dashboard session has expired. Reload this page to reconnect.");
        } else {
          showAuthError("Your dashboard session has expired. Run 'hogman ui' again to open a fresh link.");
        }
      }
      const err = new Error(data.error || "Request failed (" + res.status + ")");
      err.status = res.status;
      err.data = data;
      throw err;
    }
    return data;
  }

  function apiGet(path) {
    return apiRequest("GET", path);
  }

  function apiPost(path, body) {
    return apiRequest("POST", path, body);
  }

  function penAPI(suffix) {
    return "/api/pens/" + encodeURIComponent(state.activeZone) + suffix;
  }

  function showAuthError(msg) {
    els.penLoading.hidden = true;
    els.authBanner.textContent = msg;
    els.authBanner.hidden = false;
    stopPolling();
  }

  // --- Data Normalizers ---

  function getActivePenSummary() {
    return state.pens.find((p) => p.zone === state.activeZone) || null;
  }

  function getPenInfo() {
    const ov = state.overview || {};
    const penObj = ov.pen || {};
    const plObj = ov.pen_lock || ov.pen_lock_status || {};
    const sum = getActivePenSummary();
    const zone = penObj.zone || state.activeZone || (sum && sum.zone) || "";
    const penLockEnabled =
      penObj.pen_lock_enabled !== undefined
        ? Boolean(penObj.pen_lock_enabled)
        : plObj.enabled !== undefined
          ? Boolean(plObj.enabled)
          : Boolean(penObj.pen_locked !== false);
    const activeKeysCount =
      typeof penObj.active_keys_count === "number"
        ? penObj.active_keys_count
        : Array.isArray(plObj.active_keys)
          ? plObj.active_keys.length
          : Number(plObj.active_key_count || 0);
    const lastSynced = penObj.last_synced_at || plObj.last_synced_unix || "";
    const warnings = Array.isArray(penObj.warnings) ? penObj.warnings : [];
    return {
      zone: zone,
      shortName: penObj.short_name || (sum && sum.short_name) || shortPenLabel(zone),
      downloadBaseURL: penObj.download_base_url || ov.download_base_url || "",
      loginServer: penObj.login_server || "",
      penLockEnabled,
      activeKeysCount,
      lastSynced,
      warnings,
    };
  }

  function getMeInfo() {
    const ov = state.overview || {};
    const me = ov.me || {};
    const handle = me.handle || (me.member && me.member.handle) || "";
    const role = (me.role || "").toLowerCase();
    const isOwner = Boolean(me.is_owner || role === "owner");
    const isAdmin = Boolean(me.is_admin || isOwner || role === "admin");
    const canSignPenLock = Boolean(me.can_sign_penlock);
    const canApproveOwnDevices = Boolean(me.can_approve_own_devices || canSignPenLock);
    const owners = typeof me.owners === "number" ? me.owners : 0;
    const billing = me.billing && typeof me.billing === "object" ? me.billing : null;
    const penDelete = me.pen_delete && typeof me.pen_delete === "object" ? me.pen_delete : null;
    return { handle, role, isOwner, isAdmin, canSignPenLock, canApproveOwnDevices, owners, billing, penDelete };
  }

  function canPerformPenLockSigning() {
    const pen = getPenInfo();
    const me = getMeInfo();
    return Boolean(pen.penLockEnabled && me.canSignPenLock);
  }

  function canApproveOwnPenLockDevices() {
    const pen = getPenInfo();
    const me = getMeInfo();
    return Boolean(pen.penLockEnabled && (me.canSignPenLock || me.canApproveOwnDevices));
  }

  function canCreateOrDeleteSubPen() {
    const pen = getPenInfo();
    const me = getMeInfo();
    return Boolean(me.isOwner && (!pen.penLockEnabled || me.canSignPenLock));
  }

  function canEditSubPenDetails(sp) {
    const me = getMeInfo();
    return Boolean(me.isOwner || (sp && sp.isMember && sp.myRole === "admin"));
  }

  function canMutateSubPenMembership(sp) {
    const pen = getPenInfo();
    const me = getMeInfo();
    if (pen.penLockEnabled) {
      return Boolean(me.isOwner && me.canSignPenLock);
    }
    return Boolean(me.isOwner || (sp && sp.isMember && sp.myRole === "admin"));
  }

  function canShareIntoSubPen(sp) {
    const pen = getPenInfo();
    const me = getMeInfo();
    if (pen.penLockEnabled) {
      return Boolean(me.isOwner && me.canSignPenLock);
    }
    return Boolean(me.isOwner || (sp && sp.isMember));
  }

  function getParentMemberRole(handle) {
    const h = String(handle || "").trim().toLowerCase();
    if (!h) return "";
    const ov = state.overview || {};
    const members = Array.isArray(ov.members) ? ov.members : [];
    const hit = members.find((m) => String((m && m.handle) || "").trim().toLowerCase() === h);
    return hit ? String(hit.role || "member").trim().toLowerCase() : "";
  }

  function canRemoveSpecificSubPenMember(sp, targetHandle, targetRole) {
    const pen = getPenInfo();
    const me = getMeInfo();
    const h = String(targetHandle || "").trim().toLowerCase();
    const isSelf = Boolean(me.handle && h === me.handle.toLowerCase());
    if (pen.penLockEnabled) {
      return Boolean(me.isOwner && me.canSignPenLock);
    }
    if (isSelf) return Boolean(sp && sp.isMember);
    if (me.isOwner) return true;
    if (sp && sp.isMember && sp.myRole === "admin") {
      const parentRole = getParentMemberRole(h);
      return String(targetRole || "member").toLowerCase() !== "admin" && parentRole !== "owner";
    }
    return false;
  }

  function showSubPenActionToast(baseMsg, res) {
    const warnings = Array.isArray(res && res.warnings)
      ? res.warnings.map((w) => String(w || "").trim()).filter(Boolean)
      : [];
    if (warnings.length > 0) {
      showToast(baseMsg + " Warning: " + warnings.join(" "));
      return;
    }
    showToast(baseMsg);
  }

  function normalizeSubPen(raw) {
    const rawSlug = String((raw && raw.slug) || "").trim().toLowerCase();
    const slug = rawSlug && !validateSubPenSlugClient(rawSlug) ? rawSlug : "";
    const rawDisplayName = String((raw && raw.display_name) || "").trim();
    const description = String((raw && raw.description) || "").trim();
    const members = Array.isArray(raw && raw.members)
      ? raw.members
          .filter((m) => m && m.handle)
          .map((m) => ({
            memberID: Number(m.member_id || 0),
            uid: String(m.uid || "").trim(),
            handle: String(m.handle || "").trim().toLowerCase(),
            role: String(m.role || "member").trim().toLowerCase(),
          }))
      : [];
    const memberCount = typeof raw.member_count === "number" ? raw.member_count : members.length;
    const shareCount = typeof raw.share_count === "number" ? raw.share_count : 0;
    const pendingSiteCount = typeof raw.pending_site_count === "number" ? raw.pending_site_count : 0;
    return {
      raw,
      id: Number((raw && raw.id) || 0),
      slug,
      displayName: rawDisplayName || slug,
      rawDisplayName,
      description,
      createdAt: Number((raw && raw.created_at) || 0),
      isMember: Boolean(raw && raw.is_member),
      myRole: String((raw && raw.my_role) || "").trim().toLowerCase(),
      memberCount,
      shareCount,
      pendingSiteCount,
      members,
    };
  }

  function getSubPens() {
    const ov = state.overview || {};
    const raw = Array.isArray(ov.subpens) ? ov.subpens : [];
    return raw.map(normalizeSubPen).filter((sp) => Boolean(sp.slug));
  }

  function findSubPen(slug) {
    const clean = String(slug || "").trim().toLowerCase();
    if (!clean) return null;
    return getSubPens().find((sp) => sp.slug === clean) || null;
  }

  function findManageableServerForCurrentPen() {
    const zone = String(state.activeZone || "").trim().toLowerCase();
    if (!zone) return null;
    const ov = state.overview || {};
    const machines = (Array.isArray(ov.machines) ? ov.machines : []).map((m) => normalizeMachine(m, zone));
    const candidates = [];
    machines.forEach((m) => {
      if (!m.approved) return;
      if (!m.sharesOnly && !m.needsSiteApproval && m.consoleFQDN) {
        const known = findManagedServerByConsole(zone, m.consoleFQDN);
        candidates.push({
          primaryZone: zone,
          consoleFQDN: m.consoleFQDN,
          shortName: m.shortName,
          displayName: m.displayName,
          hostname: m.hostname,
          nodePubKeyHex: m.nodePubKeyHex,
          online: m.online,
          canManage: m.canManage,
          pens: known && Array.isArray(known.pens) ? known.pens : [],
          isPrimary: true,
        });
        return;
      }
      if (m.sharesOnly) {
        const linked = findLinkedManagedServer(zone, m.nodePubKeyHex);
        if (linked && linked.console_fqdn && linked.primary_zone) {
          candidates.push({
            primaryZone: linked.primary_zone,
            consoleFQDN: linked.console_fqdn,
            shortName: linked.short_name || shortNameFromFQDN(linked.console_fqdn, linked.primary_zone),
            displayName: linked.label || m.displayName,
            hostname: linked.hostname || m.hostname,
            nodePubKeyHex: linked.node_pubkey_hex || "",
            online: Boolean(linked.online || m.online),
            canManage: linked.can_manage !== false,
            pens: Array.isArray(linked.pens) ? linked.pens : [],
            isPrimary: false,
          });
        }
      }
    });
    if (!candidates.length && Array.isArray(state.myServers)) {
      state.myServers.forEach((srv) => {
        if (!srv || !srv.console_fqdn || !srv.primary_zone) return;
        const pens = Array.isArray(srv.pens) ? srv.pens : [];
        const matchPen = pens.find(
          (p) =>
            String((p && p.zone) || "").trim().toLowerCase() === zone &&
            p.verified_in_pen !== false &&
            p.can_share !== false
        );
        if (!matchPen) return;
        candidates.push({
          primaryZone: srv.primary_zone,
          consoleFQDN: srv.console_fqdn,
          shortName: srv.short_name || shortNameFromFQDN(srv.console_fqdn, srv.primary_zone),
          displayName: srv.label || srv.hostname || "Server",
          hostname: srv.hostname || "",
          nodePubKeyHex: srv.node_pubkey_hex || "",
          online: Boolean(srv.online),
          canManage: srv.can_manage !== false,
          pens,
          isPrimary: Boolean(matchPen.primary),
        });
      });
    }
    if (!candidates.length) return null;
    candidates.sort((a, b) => {
      if (a.online !== b.online) return a.online ? -1 : 1;
      if (a.isPrimary !== b.isPrimary) return a.isPrimary ? -1 : 1;
      return String(a.displayName || "").localeCompare(String(b.displayName || ""));
    });
    return candidates[0];
  }

  function normalizePendingApproval(raw) {
    const nodePubKeyHex = String(raw.node_pubkey_hex || "").trim();
    const rawDevID = Number(raw.device_id || 0);
    const deviceID = Number.isFinite(rawDevID) && rawDevID > 0 ? Math.floor(rawDevID) : 0;
    const deviceName = raw.device_name || raw.hostname || raw.target || "New computer";
    const handle = raw.handle || raw.owner || "";
    const kind = String(raw.kind || "personal").toLowerCase();
    const sasCode = String(raw.sas_code || raw.verified_sas || raw.device_sas || raw.sas || "").trim();
    const sasWords = Array.isArray(raw.sas_words)
      ? raw.sas_words.join(" · ")
      : String(raw.sas_words || "");
    const consoleFQDN = String(raw.console_fqdn || "").trim();
    const consoleShortName = String(raw.console_short_name || "").trim();
    const consoleSiteSASCode = String(raw.console_site_sas_code || "").trim();
    const consoleSiteSASWords = Array.isArray(raw.console_site_sas_words)
      ? raw.console_site_sas_words.join(" · ")
      : String(raw.console_site_sas_words || "");
    const isServer = kind === "server" || Boolean(consoleShortName || consoleFQDN);
    const canApprove = typeof raw.can_approve === "boolean" ? raw.can_approve : canPerformPenLockSigning();
    return {
      raw,
      key: nodePubKeyHex || (deviceName + ":" + handle),
      nodePubKeyHex,
      deviceID,
      canApprove,
      canReject: Boolean(raw.can_reject),
      memberUID: raw.member_uid || "",
      deviceName,
      handle,
      kind,
      isServer,
      sasCode,
      sasWords,
      consoleFQDN,
      consoleShortName,
      consoleSiteSASCode,
      consoleSiteSASWords,
    };
  }

  function normalizeMachine(raw, zone) {
    const consoleFQDN = String(raw.console_fqdn || "").trim();
    const sharesOnly = Boolean(raw.shares_only || !consoleFQDN);
    const shortName = sharesOnly
      ? ""
      : (raw.console_short_name || raw.short_name || shortNameFromFQDN(consoleFQDN, zone));
    const hostname = raw.device_name || raw.hostname || "";
    const displayName = raw.display_name || raw.note || hostname || shortName || "Server";
    const rawRmID = raw.remove_device_id !== undefined ? raw.remove_device_id : (raw.device_id || raw.id);
    const removeDeviceID = rawRmID && Number(rawRmID) > 0 ? Number(rawRmID) : null;
    const nodePubKeyHex = String(raw.node_pubkey_hex || "").trim().toLowerCase();
    return {
      raw,
      displayName,
      hostname,
      consoleFQDN: sharesOnly ? "" : consoleFQDN,
      shortName,
      sharesOnly,
      nodePubKeyHex,
      approved: raw.approved !== false,
      memberUID: String(raw.member_uid || "").trim(),
      removeDeviceID,
      canManage: raw.can_manage !== false,
      owner: raw.owner || raw.handle || raw.member || "",
      online: Boolean(raw.online),
      lastSeen: raw.last_seen || "",
      needsSiteApproval: sharesOnly ? false : Boolean(raw.needs_site_approval),
      serverTarget: raw.server_target || nodePubKeyHex || raw.node_key || hostname,
      platform: raw.platform || "",
    };
  }

  function findLinkedManagedServer(zone, nodePubKeyHex) {
    const z = String(zone || "").trim().toLowerCase().replace(/\.$/, "");
    const pub = String(nodePubKeyHex || "").trim().toLowerCase();
    if (!z || !PUBKEY_HEX64_RE.test(pub)) return null;
    const serverID = state.sharesOnlyLinks[z + "|" + pub];
    if (!serverID) return null;
    return state.myServersById.get(serverID) || null;
  }

  function findManagedServerByConsole(zone, consoleFQDN) {
    const z = String(zone || "").trim().toLowerCase().replace(/\.$/, "");
    const fqdn = String(consoleFQDN || "").trim().toLowerCase().replace(/\.$/, "");
    if (!z || !fqdn) return null;
    return state.myServersById.get(z + "|" + fqdn) || null;
  }

  function normalizeSite(raw, zone) {
    const fqdn = raw.fqdn || raw.name || "";
    const shortName = raw.short_name || shortNameFromFQDN(fqdn, zone);
    const rawRmID = raw.remove_device_id !== undefined ? raw.remove_device_id : raw.device_id;
    const removeDeviceID = rawRmID && Number(rawRmID) > 0 ? Number(rawRmID) : null;
    const url = safePenSiteURL(fqdn, zone) || "";
    const rawSubPen = String(raw.subpen || "").trim().toLowerCase();
    const normZone = String(zone || "").trim().toLowerCase().replace(/\.$/, "");
    const normHost = String(fqdn || "").trim().toLowerCase().replace(/\.$/, "");
    let subpen = "";
    if (rawSubPen && normZone && !validateSubPenSlugClient(rawSubPen) && normHost.endsWith("." + normZone)) {
      const rel = normHost.slice(0, -(normZone.length + 1));
      const labels = rel.split(".");
      if (labels.length === 2 && labels[1] === rawSubPen && DNS_LABEL_RE.test(labels[0]) && !labels[0].startsWith("xn--")) {
        subpen = rawSubPen;
      }
    }
    const subpenName = subpen ? String(raw.subpen_name || "").trim() : "";
    return {
      raw,
      fqdn,
      shortName,
      url,
      subpen,
      subpenName,
      note: raw.note || "",
      member: raw.member || raw.owner || raw.handle || "",
      online: Boolean(raw.online),
      lastSeen: raw.last_seen || "",
      isPrivate: Boolean(raw.private),
      canManage: raw.can_manage !== false,
      penLockVerified: raw.pen_lock_verified !== undefined ? Boolean(raw.pen_lock_verified) : true,
      needsSiteApproval: Boolean(raw.needs_site_approval),
      deviceName: String(raw.device_name || raw.server_name || "").trim(),
      serverTarget: raw.server_target || raw.server_node_key || raw.node_pubkey_hex || raw.device_name || "",
      removeDeviceID,
    };
  }

  function normalizePortShare(raw) {
    if (!raw || typeof raw !== "object") return null;
    const rawSubPen = String(raw.subpen || "").trim().toLowerCase();
    if (rawSubPen && validateSubPenSlugClient(rawSubPen)) return null;
    const subpen = rawSubPen;
    const name = String(raw.name || "").trim().toLowerCase();
    if (!isValidPortShareNameForScope(subpen, name)) return null;
    const proto = String(raw.proto || "").trim().toLowerCase();
    if (!VALID_PORT_SHARE_PROTOS.has(proto)) return null;
    const rawPorts = Array.isArray(raw.ports) ? raw.ports : [];
    const ports = rawPorts
      .map((n) => Number(n))
      .filter((n) => Number.isInteger(n) && n >= 1024 && n <= 65535);
    if (!ports.length || ports.length > 4 || ports.length !== rawPorts.length) return null;

    let tunnel = null;
    if (raw.tunnel && typeof raw.tunnel === "object") {
      const t = raw.tunnel;
      const localPorts = Array.isArray(t.local_ports)
        ? t.local_ports.map((n) => Number(n)).filter((n) => Number.isInteger(n) && n > 0 && n <= 65535)
        : [];
      tunnel = {
        key: String(t.key || portShareKey(subpen, name)),
        localAddr: String(t.local_addr || "").trim(),
        localPorts: localPorts,
        direct: Boolean(t.direct),
        latencyMs: Number.isFinite(Number(t.latency_ms)) ? Number(t.latency_ms) : 0,
        status: String(t.status || "").trim().toLowerCase(),
        error: String(t.error || "").trim(),
        code: String(t.code || "").trim(),
      };
    }

    return {
      raw,
      id: Number(raw.id || 0),
      key: portShareKey(subpen, name),
      name,
      subpen,
      subpenName: subpen ? String(raw.subpen_name || "").trim() : "",
      proto,
      ports,
      deviceID: Number(raw.device_id || 0),
      deviceName: String(raw.device_name || "").trim(),
      nodePubKeyHex: String(raw.node_pubkey_hex || "").trim().toLowerCase(),
      member: String(raw.member || raw.member_handle || raw.owner || "").trim(),
      note: String(raw.note || "").trim(),
      allowFragmentedUDP: Boolean(raw.allow_fragmented_udp),
      online: Boolean(raw.online),
      canManage: raw.can_manage !== false,
      penLockVerified: raw.pen_lock_verified !== undefined ? Boolean(raw.pen_lock_verified) : true,
      needsApproval: Boolean(raw.needs_approval),
      tunnel,
    };
  }

  function getNormalizedPortShares() {
    const ov = state.overview || {};
    const rawList = Array.isArray(ov.port_shares) ? ov.port_shares : [];
    return rawList.map(normalizePortShare).filter(Boolean);
  }

  function snapshotPendingKeys() {
    if (!state.overview) return null;
    const pendingRaw = Array.isArray(state.overview.pending_approvals) ? state.overview.pending_approvals : [];
    return new Set(pendingRaw.map((raw) => normalizePendingApproval(raw).key));
  }

  // --- Header & Pen Switcher ---

  function renderPenSwitcher() {
    els.penSwitcher.replaceChildren();
    if (!state.pens.length) return;

    if (state.pens.length <= 5) {
      state.pens.forEach((p) => {
        const cls = "pen-pill" +
          (p.zone === state.activeZone ? " active" : "") +
          (!p.running || !p.supports_dashboard ? " pen-pill-offline" : "");
        const btn = el("button", cls);
        btn.type = "button";
        btn.appendChild(document.createTextNode(p.short_name || p.zone));
        if (p.pending_count > 0) {
          btn.appendChild(el("span", "count-pill", String(p.pending_count)));
        }
        btn.addEventListener("click", () => selectPen(p.zone));
        els.penSwitcher.appendChild(btn);
      });
    } else {
      const sel = el("select", "pen-select");
      sel.setAttribute("aria-label", "Select pen");
      state.pens.forEach((p) => {
        const opt = document.createElement("option");
        opt.value = p.zone;
        let label = p.short_name || p.zone;
        if (p.pending_count > 0) label += " (" + p.pending_count + " waiting)";
        if (!p.running) label += " — offline";
        opt.textContent = label;
        opt.selected = p.zone === state.activeZone;
        sel.appendChild(opt);
      });
      sel.addEventListener("change", () => selectPen(sel.value));
      els.penSwitcher.appendChild(sel);
    }
  }

  function renderPenLockHeaderPill() {
    if (!state.overview) {
      els.penlockPill.hidden = true;
      return;
    }
    const pen = getPenInfo();
    els.penlockPill.className = pen.penLockEnabled ? "badge badge-green" : "badge badge-amber";
    els.penlockPillText.textContent = pen.penLockEnabled ? "Protected" : "Unprotected";
    els.penlockPill.hidden = false;
  }

  // --- Sidebar Navigation & Action Badges ---

  function updateSidebarBadge(badgeEl, count) {
    if (count > 0) {
      badgeEl.textContent = String(count);
      badgeEl.setAttribute("aria-label", count + " waiting for approval");
      badgeEl.hidden = false;
    } else {
      badgeEl.textContent = "";
      badgeEl.removeAttribute("aria-label");
      badgeEl.hidden = true;
    }
  }

  function syncSidebarSubPenActiveState() {
    if (!els.sidebarSubpensList) return;
    els.sidebarSubpensList.querySelectorAll(".sidebar-subpen-item").forEach((b) => {
      const active =
        state.activeView === "subpen" &&
        Boolean(state.activeSubPenSlug) &&
        b.dataset.subpen === state.activeSubPenSlug;
      b.classList.toggle("active", active);
      if (active) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
  }

  function renderSidebarSubPens(subpens, sites, portShares) {
    if (!els.sidebarSubpens) return;
    const me = getMeInfo();
    const list = Array.isArray(subpens) ? subpens : [];
    const showBlock = list.length > 0 || me.isOwner;
    els.sidebarSubpens.hidden = !showBlock;
    if (!showBlock) {
      if (els.sidebarSubpensList) els.sidebarSubpensList.replaceChildren();
      return;
    }

    const canCreate = canCreateOrDeleteSubPen();
    const nonSignerTip = "Use your main device with Pen Lock signing enabled to create sub-pens.";
    if (els.sidebarSubpenNewBtn) {
      els.sidebarSubpenNewBtn.hidden = !me.isOwner;
      els.sidebarSubpenNewBtn.disabled = !canCreate;
      els.sidebarSubpenNewBtn.title = canCreate ? "" : nonSignerTip;
    }

    if (els.sidebarSubpensList) {
      els.sidebarSubpensList.replaceChildren();
      const siteList = Array.isArray(sites) ? sites : [];
      const portShareList = Array.isArray(portShares) ? portShares : [];
      list.forEach((sp) => {
        const pendingFromSites = siteList.filter((s) => s.subpen === sp.slug && s.needsSiteApproval).length;
        const pendingFromPortShares = portShareList.filter((ps) => ps.subpen === sp.slug && ps.needsApproval).length;
        const pendingCount = Math.max(sp.pendingSiteCount || 0, pendingFromSites + pendingFromPortShares);
        const isActive = state.activeView === "subpen" && state.activeSubPenSlug === sp.slug;
        const cls =
          "sidebar-subpen-item" +
          (isActive ? " active" : "") +
          (!sp.isMember ? " subpen-not-member" : "");
        const btn = el("button", cls);
        btn.type = "button";
        btn.dataset.subpen = sp.slug;
        if (isActive) btn.setAttribute("aria-current", "page");
        btn.title =
          sp.displayName +
          " (" +
          sp.slug +
          ") · " +
          sp.memberCount +
          (sp.memberCount === 1 ? " person" : " people") +
          " · " +
          sp.shareCount +
          (sp.shareCount === 1 ? " share" : " shares") +
          (!sp.isMember ? " · Not a member" : "");

        const glyph = el("span", "subpen-tree-glyph", "↳");
        glyph.setAttribute("aria-hidden", "true");
        btn.appendChild(glyph);
        btn.appendChild(el("span", "subpen-nav-label", sp.displayName));

        if (pendingCount > 0) {
          const pendBadge = el("span", "nav-badge", String(pendingCount));
          pendBadge.setAttribute("aria-label", pendingCount + " pending site approval" + (pendingCount === 1 ? "" : "s"));
          btn.appendChild(pendBadge);
        }
        btn.appendChild(el("span", "subpen-count-pill", String(sp.memberCount)));
        btn.addEventListener("click", () => openSubPenView(sp.slug));
        els.sidebarSubpensList.appendChild(btn);
      });
    }

    if (els.sidebarSubpenHint) {
      els.sidebarSubpenHint.hidden = !(list.length === 0 && me.isOwner);
      els.sidebarSubpenHint.disabled = !canCreate;
      els.sidebarSubpenHint.title = canCreate ? "" : nonSignerTip;
    }
  }

  function openSubPenView(slug) {
    const clean = String(slug || "").trim().toLowerCase();
    if (!clean) {
      setActiveView("home");
      return;
    }
    const changed = state.activeSubPenSlug !== clean;
    state.activeSubPenSlug = clean;
    if (changed) {
      state.subpenEditOpen = false;
      state.subpenDeleteOpen = false;
      state.subpenDeleteForce = false;
      state.subpenDeleteShownShareCount = 0;
      state.subpenMemberSearch = "";
      state.subpenPendingForceRemove = null;
      if (state.subpenFeedback && state.subpenFeedback.slug !== clean) {
        state.subpenFeedback = null;
      }
      if (els.subpenEditForm) els.subpenEditForm.hidden = true;
      if (els.subpenDeleteForm) els.subpenDeleteForm.hidden = true;
      if (els.subpenDeleteOpenRow) els.subpenDeleteOpenRow.hidden = false;
      if (els.subpenMemberSearch) els.subpenMemberSearch.value = "";
    }
    setActiveView("subpen");
    renderSubPenView();
  }

  function setActiveView(view) {
    const me = getMeInfo();
    const validViews = ["my-servers", "home", "subpen", "servers", "devices", "members", "activity", "settings"];
    if (!validViews.includes(view)) view = "home";
    if ((view === "members" || view === "activity") && !me.isAdmin) view = "home";
    if (view === "subpen" && (!state.activeSubPenSlug || !findSubPen(state.activeSubPenSlug))) {
      view = "home";
    }

    state.activeView = view;
    if (view !== "subpen") {
      state.subpenEditOpen = false;
      state.subpenDeleteOpen = false;
      state.subpenPendingForceRemove = null;
    }
    state.editingInlineKey = "";
    state.confirmingRejectKeys.clear();
    clearArmedButtons();

    els.sidebarNav.querySelectorAll(".nav-item").forEach((b) => {
      const active = b.dataset.view === view;
      b.classList.toggle("active", active);
      if (active) b.setAttribute("aria-current", "page");
      else b.removeAttribute("aria-current");
    });
    syncSidebarSubPenActiveState();

    els.viewMyServers.hidden = view !== "my-servers";
    els.viewHome.hidden = view !== "home";
    if (els.viewSubpen) els.viewSubpen.hidden = view !== "subpen";
    els.viewServers.hidden = view !== "servers";
    els.viewDevices.hidden = view !== "devices";
    els.viewMembers.hidden = view !== "members";
    els.viewActivity.hidden = view !== "activity";
    els.viewSettings.hidden = view !== "settings";

    if (view === "my-servers") {
      els.billingBanner.hidden = true;
      els.nonSignerBanner.hidden = true;
      renderMyServers();
      loadMyServers(true);
    } else {
      renderBillingBanner();
      const canSign = canPerformPenLockSigning();
      els.nonSignerBanner.hidden = !(me.isAdmin && !canSign);
    }

    if (view === "subpen") {
      renderSubPenView();
    }
    if (view === "servers") {
      renderConnectOSContent();
      syncConnectControls();
      syncConnectPanelExpanded(getCurrentMachineCount());
    }
    if (view === "activity" && me.isAdmin && state.auditLoadedZone !== state.activeZone) {
      loadActivity(false);
    }
    schedulePoll();
  }

  function showPenLoading(label) {
    els.penUnavailable.hidden = true;
    els.penWorkspace.hidden = true;
    els.machineDetailView.hidden = true;
    els.penLoadingText.textContent = label ? "Loading " + label + "…" : "Loading…";
    els.penLoading.hidden = false;
  }

  function showPenUnavailable(title, body, showRetry) {
    els.penLoading.hidden = true;
    els.penWorkspace.hidden = true;
    els.machineDetailView.hidden = true;
    els.penUnavailableTitle.textContent = title;
    els.penUnavailableBody.textContent = body;
    els.penUnavailableActions.replaceChildren();
    if (showRetry) {
      const retryBtn = el("button", "btn btn-primary", "Try again");
      retryBtn.type = "button";
      retryBtn.addEventListener("click", () => loadPensAndOverview(false));
      els.penUnavailableActions.appendChild(retryBtn);
    }
    els.penUnavailable.hidden = false;
  }

  // --- Transient State Cleanup on Pen Switch ---

  function clearConnectCodeState() {
    state.connectCode = "";
    state.connectBaselinePendingKeys = null;
    state.connectPanelExpanded = null;
    els.connectCodeValue.textContent = "";
    els.connectCodeExpiry.textContent = "";
    els.connectCodeBox.hidden = true;
    els.connectListeningRow.hidden = true;
    els.connectCodeError.hidden = true;
    els.connectGenCodeBtn.textContent = "Generate setup command";
  }

  function clearAddDeviceState() {
    state.addDeviceReqSeq++;
    state.addDeviceToken = "";
    state.addDeviceLink = "";
    state.addDeviceShort = "";
    state.addDeviceCLI = "";
    els.addDeviceLoading.hidden = true;
    els.addDeviceError.hidden = true;
    els.addDeviceResult.hidden = true;
    if (els.addDeviceLinkBox) els.addDeviceLinkBox.hidden = false;
    els.addDeviceLinkValue.textContent = "";
    els.addDeviceShortValue.textContent = "";
    els.addDeviceShortBox.hidden = true;
    els.addDeviceCliValue.textContent = "";
    els.addDeviceCliBox.hidden = true;
    els.addDeviceExpiry.textContent = "";
    els.addDevicePenLockNote.hidden = true;
    els.addDeviceBtn.disabled = false;
    els.addDeviceBtn.textContent = "Create a one-time join link";
  }

  function clearInviteState() {
    state.inviteReqSeq++;
    state.inviteInFlight = false;
    state.inviteToken = "";
    state.inviteCmd = "";
    els.inviteHandle.value = "";
    els.inviteRole.value = "member";
    els.inviteError.hidden = true;
    els.inviteResultBox.hidden = true;
    els.inviteCmdValue.textContent = "";
    els.inviteSubmitBtn.textContent = "Create invite code";
  }

  function resetPenTransientState() {
    state.connectReqSeq++;
    state.connectGenInFlight = false;
    clearConnectCodeState();
    els.serversApprovedBanner.hidden = true;
    els.serversApprovedBanner.replaceChildren();
    clearAddDeviceState();
    clearInviteState();
    state.auditEntries = [];
    state.auditLoadedZone = "";
    state.auditShown = 25;
    state.auditReqSeq++;
    state.penDeleteTarget = "";
    resetPenDeleteForm();
    state.activeSubPenSlug = "";
    if (state.activeView === "subpen") state.activeView = "home";
    state.subpenEditOpen = false;
    state.subpenDeleteOpen = false;
    state.subpenDeleteTarget = "";
    state.subpenDeleteForce = false;
    state.subpenDeleteShownShareCount = 0;
    state.subpenMemberSearch = "";
    state.subpenPendingForceRemove = null;
    state.subpenFeedback = null;
    if (els.viewSubpen) els.viewSubpen.hidden = true;
    if (els.sidebarSubpens) els.sidebarSubpens.hidden = true;
    els.billingBanner.hidden = true;
    els.nonSignerBanner.hidden = true;
    els.successBanner.hidden = true;
    state.editingInlineKey = "";
    state.confirmingRejectKeys.clear();
    state.tunnelErrors = Object.create(null);
    state.tunnelBusyKeys.clear();
    clearArmedButtons();
    closeFolderModal();
    closePortModal();
    closeDangerConfirmModal();
    closeCreateSubPenModal();
    closeApprovePortShareModal();
    closeApproveSiteModal();
  }

  // --- Pending Approval Cards (used on Servers & Devices views) ---

  function buildPendingApprovalCard(item) {
    const canApprove = Boolean(item.canApprove);
    const card = el("div", "row-card row-card-amber");

    const top = el("div", "row-main");
    const left = el("div", "row-left");
    const titleLine = el("div", "row-title-line");
    titleLine.appendChild(el("span", "row-title", item.deviceName));
    titleLine.appendChild(makeBadge("amber", item.isServer ? "Server" : "Personal device", false));
    if (item.handle) {
      titleLine.appendChild(makeBadge("muted", "Owner: " + item.handle, false));
    }
    left.appendChild(titleLine);
    top.appendChild(left);
    card.appendChild(top);

    const hasConsoleSiteSAS = Boolean(item.consoleFQDN && item.consoleSiteSASCode);
    const renderedConsoleSiteSAS = hasConsoleSiteSAS ? item.consoleSiteSASCode : "";
    if (hasConsoleSiteSAS || item.sasCode) {
      const sasBlock = el("div", "sas-block");
      if (hasConsoleSiteSAS) {
        const sasLine = el("div", "sas-line");
        sasLine.appendChild(el("span", "", "Verify code matches that server:"));
        sasLine.appendChild(el("span", "sas-code", renderedConsoleSiteSAS));
        sasBlock.appendChild(sasLine);
        if (item.consoleSiteSASWords) {
          sasBlock.appendChild(el("div", "sas-words", item.consoleSiteSASWords));
        }
        const addrLine = el("div", "sas-line sas-addr-line");
        addrLine.appendChild(el("span", "muted", "Console address:"));
        addrLine.appendChild(el("code", "", item.consoleFQDN));
        sasBlock.appendChild(addrLine);
      } else {
        const sasLine = el("div", "sas-line");
        sasLine.appendChild(
          el("span", "", item.isServer ? "Verify code matches that server:" : "Verify code matches that device:")
        );
        sasLine.appendChild(el("span", "sas-code", item.sasCode));
        sasBlock.appendChild(sasLine);
        if (item.sasWords) {
          sasBlock.appendChild(el("div", "sas-words", item.sasWords));
        }
      }
      card.appendChild(sasBlock);
    }

    const errRow = el("div", "callout-inline-err");
    errRow.setAttribute("role", "alert");
    errRow.hidden = true;
    card.appendChild(errRow);

    const controls = el("div", "approve-controls");
    if (!canApprove) {
      controls.appendChild(
        el(
          "span",
          "muted",
          "Approve this from your main device with Pen Lock signing enabled (or ask a pen owner)."
        )
      );
    }

    const actionsWrap = el("div", "approve-actions");

    function renderConfirmRejectActions() {
      actionsWrap.replaceChildren();
      const confirmBtn = el("button", "btn btn-danger btn-danger-armed", "Confirm reject");
      confirmBtn.type = "button";
      const cancelBtn = el("button", "btn btn-secondary", "Cancel");
      cancelBtn.type = "button";

      cancelBtn.addEventListener("click", () => {
        state.confirmingRejectKeys.delete(item.key);
        errRow.hidden = true;
        renderDefaultActions();
      });

      confirmBtn.addEventListener("click", async () => {
        errRow.hidden = true;
        confirmBtn.disabled = true;
        cancelBtn.disabled = true;
        confirmBtn.textContent = "Rejecting…";
        try {
          await apiPost(penAPI("/reject-node"), {
            node_pubkey_hex: item.nodePubKeyHex,
            device_id: item.deviceID,
          });
          state.confirmingRejectKeys.delete(item.key);
          showToast("Rejected " + item.deviceName + ".");
          await refreshCurrentPen(true);
        } catch (err) {
          state.confirmingRejectKeys.delete(item.key);
          errRow.textContent = "Could not reject: " + err.message;
          errRow.hidden = false;
          showToast("Could not reject: " + err.message, { isError: true });
          renderDefaultActions();
        }
      });

      actionsWrap.appendChild(confirmBtn);
      actionsWrap.appendChild(cancelBtn);
    }

    function renderDefaultActions() {
      actionsWrap.replaceChildren();
      let approveBtn = null;
      let rejectBtn = null;

      if (canApprove) {
        approveBtn = el("button", "btn btn-primary", "Approve");
        approveBtn.type = "button";
        approveBtn.addEventListener("click", async () => {
          errRow.hidden = true;
          approveBtn.disabled = true;
          if (rejectBtn) rejectBtn.disabled = true;
          approveBtn.textContent = "Approving…";
          try {
            const reqPayload = {
              node_pubkey_hex: item.nodePubKeyHex,
              member_uid: item.memberUID,
              handle: item.handle,
              kind: item.kind,
              verified_sas: item.sasCode,
              console_fqdn: item.consoleFQDN,
              console_short_name: item.consoleShortName,
              display_name: item.deviceName,
            };
            if (renderedConsoleSiteSAS) {
              reqPayload.verified_console_site_sas = renderedConsoleSiteSAS;
            }
            const res = await apiPost(penAPI("/approve-machine"), reqPayload);
            state.confirmingRejectKeys.delete(item.key);
            const approvedFQDN = (res && res.console_fqdn) || item.consoleFQDN;
            const approvedName = (res && res.display_name) || item.deviceName;
            const approvedShort =
              (res && res.console_short_name) ||
              item.consoleShortName ||
              shortNameFromFQDN(approvedFQDN, state.activeZone);
            const consoleApproved = Boolean(res && res.console_approved && approvedFQDN);
            const warnings = Array.isArray(res && res.warnings) ? res.warnings.filter(Boolean) : [];

            const wasNewFromConnectFlow =
              item.isServer &&
              Boolean(state.connectCode) &&
              (!state.connectBaselinePendingKeys || !state.connectBaselinePendingKeys.has(item.key));
            if (wasNewFromConnectFlow) {
              clearConnectCodeState();
            }

            await refreshCurrentPen(true);
            loadMyServers(true);

            if (consoleApproved) {
              const targetMachine = {
                primaryZone: state.activeZone,
                defaultTargetZone: state.activeZone,
                consoleFQDN: approvedFQDN,
                shortName: approvedShort,
                displayName: approvedName,
                hostname: item.deviceName,
                canManage: true,
                online: true,
              };
              if (state.activeView === "servers") {
                showServersApprovedBanner(approvedName, targetMachine, warnings);
              } else {
                const msg = warnings.length
                  ? approvedName + " is approved and connected. Note: " + warnings.join(" ")
                  : approvedName + " is now approved and connected.";
                showSuccessBanner(msg, "Open & share files →", () => openMachineDetail(targetMachine));
              }
            } else if (approvedFQDN) {
              const warnText = warnings.length
                ? " " + warnings.join(" ")
                : " Approve its console site under Connected servers to start sharing files.";
              showToast("Approved " + approvedName + "." + warnText, {
                isError: warnings.length > 0,
                durationMs: 9000,
              });
            } else {
              const msg = warnings.length
                ? "Approved " + approvedName + ". Note: " + warnings.join(" ")
                : "Approved " + approvedName + ".";
              showToast(msg, { durationMs: warnings.length ? 8500 : 6000 });
            }
          } catch (err) {
            errRow.textContent = "Could not approve: " + err.message;
            errRow.hidden = false;
            showToast("Could not approve: " + err.message, { isError: true });
            approveBtn.disabled = false;
            if (rejectBtn) rejectBtn.disabled = false;
            approveBtn.textContent = "Approve";
          }
        });
        actionsWrap.appendChild(approveBtn);
      }

      if (item.canReject) {
        rejectBtn = el("button", "btn btn-danger", "Reject");
        rejectBtn.type = "button";
        rejectBtn.addEventListener("click", () => {
          errRow.hidden = true;
          state.confirmingRejectKeys.add(item.key);
          renderConfirmRejectActions();
        });
        actionsWrap.appendChild(rejectBtn);
      }
    }

    if (item.canReject && state.confirmingRejectKeys.has(item.key)) {
      renderConfirmRejectActions();
    } else {
      renderDefaultActions();
    }

    if (actionsWrap.childNodes.length > 0) {
      controls.appendChild(actionsWrap);
    }
    if (controls.childNodes.length > 0) {
      card.appendChild(controls);
    }

    return card;
  }

  // --- Shared Server Card Builder ---

  function buildServerCard(m, opts) {
    const showManageActions = Boolean(opts && opts.showManageActions);
    const canSign = canPerformPenLockSigning();
    const me = getMeInfo();
    const linkedServer = m.sharesOnly ? findLinkedManagedServer(state.activeZone, m.nodePubKeyHex) : null;
    const isLinkedCrossPen = Boolean(linkedServer && linkedServer.console_fqdn && linkedServer.primary_zone);
    const isOtherMember = Boolean(
      m.sharesOnly &&
        !isLinkedCrossPen &&
        m.owner &&
        (!me.handle || m.owner.toLowerCase() !== me.handle.toLowerCase())
    );
    const canOpenDetail = (!m.sharesOnly && !m.needsSiteApproval && Boolean(m.consoleFQDN)) || isLinkedCrossPen;

    function openThisServer() {
      if (isLinkedCrossPen) {
        openMachineDetail({
          primaryZone: linkedServer.primary_zone,
          consoleFQDN: linkedServer.console_fqdn,
          shortName: linkedServer.short_name || shortNameFromFQDN(linkedServer.console_fqdn, linkedServer.primary_zone),
          displayName: linkedServer.label || m.displayName,
          hostname: linkedServer.hostname || m.hostname,
          nodePubKeyHex: linkedServer.node_pubkey_hex || "",
          online: Boolean(linkedServer.online || m.online),
          canManage: linkedServer.can_manage !== false,
          defaultTargetZone: state.activeZone,
          pens: Array.isArray(linkedServer.pens) ? linkedServer.pens : [],
        });
        return;
      }
      const known = findManagedServerByConsole(state.activeZone, m.consoleFQDN);
      openMachineDetail(
        Object.assign({}, m, {
          primaryZone: state.activeZone,
          defaultTargetZone: state.activeZone,
          pens: known && Array.isArray(known.pens) ? known.pens : [],
        })
      );
    }

    const card = el(
      "div",
      (!m.sharesOnly && m.needsSiteApproval ? "row-card row-card-amber" : "row-card") +
        (canOpenDetail ? " row-card-clickable" : "")
    );

    if (canOpenDetail) {
      card.addEventListener("click", (e) => {
        if (e.target.closest("button, a, input, form, label, select")) return;
        openThisServer();
      });
    }

    const main = el("div", "row-main");
    const left = el("div", "row-left");
    const titleLine = el("div", "row-title-line");

    titleLine.appendChild(el("span", "row-title", m.displayName));
    titleLine.appendChild(makeBadge(m.online ? "green" : "muted", m.online ? "Online" : "Offline", true));
    if (isLinkedCrossPen) {
      const viaLabel = linkedServer.primary_short_name || shortPenLabel(linkedServer.primary_zone);
      titleLine.appendChild(makeBadge("gold", "Managed via " + viaLabel, false));
    } else if (isOtherMember) {
      titleLine.appendChild(makeBadge("muted", "Run by " + m.owner, false));
    } else if (!m.sharesOnly && m.needsSiteApproval) {
      titleLine.appendChild(makeBadge("amber", "Needs approval", false));
    }
    left.appendChild(titleLine);

    const meta = el("div", "row-meta");
    const metaParts = [];
    if (m.hostname && m.hostname !== m.displayName) metaParts.push(m.hostname);
    if (m.platform) metaParts.push(formatPlatform(m.platform));
    if (m.owner && !isOtherMember) metaParts.push("Added by " + m.owner);
    if (!m.online && m.lastSeen) metaParts.push("Last seen " + formatRelativeTime(m.lastSeen));
    if (!m.sharesOnly && showManageActions && m.canManage && !m.removeDeviceID) {
      metaParts.push("Stop this server's shares first to disconnect it");
    }
    if (metaParts.length) {
      meta.appendChild(el("span", "", metaParts.join(" · ")));
      left.appendChild(meta);
    }

    if (m.sharesOnly && !isLinkedCrossPen && !isOtherMember) {
      const shortPen = shortPenLabel(state.activeZone);
      const shareCmd = shortPen && DNS_LABEL_RE.test(shortPen) ? "hogman share --pen " + shortPen : "hogman share";
      const hint = el("div", "row-hint");
      hint.appendChild(
        document.createTextNode(
          "Connected as shares-only (remote management lives on this server's primary pen). Share from Terminal on that computer with "
        )
      );
      hint.appendChild(el("code", "", shareCmd));
      hint.appendChild(document.createTextNode("."));
      left.appendChild(hint);
    }

    const right = el("div", "row-right");
    const inlineKey = "machine:" + (m.shortName || m.consoleFQDN || m.displayName);

    if (!m.sharesOnly && m.needsSiteApproval) {
      const approveBtn = el("button", "btn btn-primary btn-sm", "Approve");
      approveBtn.type = "button";
      if (!canSign) {
        approveBtn.disabled = true;
        approveBtn.title = "Use your main device with Pen Lock signing enabled to approve.";
      } else {
        approveBtn.addEventListener("click", () => {
          openApproveSiteModal({
            fqdn: m.consoleFQDN,
            serverTarget: m.serverTarget,
            serverName: m.displayName || m.hostname || m.shortName,
            label: m.displayName,
            reloadServers: true,
          });
        });
      }
      right.appendChild(approveBtn);
    } else if (canOpenDetail) {
      const manageBtn = el("button", "btn btn-primary btn-sm", "Manage shares →");
      manageBtn.type = "button";
      manageBtn.addEventListener("click", openThisServer);
      right.appendChild(manageBtn);
    }

    let renameForm = null;
    if (!m.sharesOnly && showManageActions && m.shortName && m.canManage) {
      const renameBtn = el("button", "btn btn-secondary btn-sm", "Rename");
      renameBtn.type = "button";
      renameForm = el("form", "inline-form");
      renameForm.hidden = true;
      const inp = el("input", "input-inline");
      inp.type = "text";
      inp.value = m.displayName;
      inp.placeholder = "Friendly server name";
      inp.required = true;
      const saveBtn = el("button", "btn btn-primary btn-sm", "Save");
      saveBtn.type = "submit";
      const cancelBtn = el("button", "btn btn-secondary btn-sm", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", () => {
        renameForm.hidden = true;
        state.editingInlineKey = "";
      });
      renameForm.appendChild(inp);
      renameForm.appendChild(saveBtn);
      renameForm.appendChild(cancelBtn);
      renameForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        const newName = inp.value.trim();
        if (!newName) return;
        saveBtn.disabled = true;
        saveBtn.textContent = "Saving…";
        try {
          await apiPost(penAPI("/rename-site"), {
            short_name: m.shortName,
            note: newName,
          });
          state.editingInlineKey = "";
          showToast("Renamed to " + newName + ".");
          await refreshCurrentPen(true);
          loadMyServers(true);
        } catch (err) {
          showToast("Could not rename: " + err.message, { isError: true });
          saveBtn.disabled = false;
          saveBtn.textContent = "Save";
        }
      });
      renameBtn.addEventListener("click", () => {
        const opening = renameForm.hidden;
        renameForm.hidden = !opening;
        state.editingInlineKey = opening ? inlineKey : "";
        if (opening) {
          inp.value = m.displayName;
          inp.focus();
          inp.select();
        }
      });
      right.appendChild(renameBtn);
    }

    if (showManageActions && m.canManage && (!m.sharesOnly || m.removeDeviceID)) {
      const removeBtn = el("button", "btn btn-danger btn-sm", "Remove");
      removeBtn.type = "button";
      if (!m.removeDeviceID) {
        removeBtn.disabled = true;
        removeBtn.title = "Stop this server's shares first to disconnect it";
      } else {
        const removeKey =
          "rm-machine:" + (m.consoleFQDN || m.shortName || m.removeDeviceID || m.serverTarget || m.displayName);
        removeBtn.addEventListener("click", async () => {
          if (!pressTwice(removeKey, removeBtn, "Click again to remove")) {
            return;
          }
          removeBtn.disabled = true;
          removeBtn.textContent = "Removing…";
          try {
            if (m.sharesOnly || !m.shortName) {
              await apiPost(penAPI("/remove-device"), {
                device_id: m.removeDeviceID,
              });
            } else {
              await apiPost(penAPI("/remove-site"), {
                short_name: m.shortName,
                fqdn: m.consoleFQDN,
                remove_device_id: m.removeDeviceID,
              });
            }
            showToast("Removed " + m.displayName + ".");
            await refreshCurrentPen(true);
            loadMyServers(true);
          } catch (err) {
            showToast("Could not remove server: " + err.message, { isError: true });
            removeBtn.disabled = false;
            removeBtn.textContent = "Remove";
          }
        });
      }
      right.appendChild(removeBtn);
    }

    main.appendChild(left);
    main.appendChild(right);
    card.appendChild(main);
    if (renameForm) card.appendChild(renameForm);
    return card;
  }

  // --- Home / Overview View Renderers ---

  function buildPortShareCard(ps, opts) {
    const o = opts || {};
    const pen = getPenInfo();
    const canSign = canPerformPenLockSigning();
    const hidePlay = Boolean(o.hidePlay);
    const key = ps.key;
    const tunnel = ps.tunnel;
    const isTunnelActive = Boolean(tunnel && (tunnel.status === "active" || tunnel.status === "reconnecting"));
    const isTunnelLost = Boolean(tunnel && tunnel.status === "lost");
    const localErr = state.tunnelErrors[key] || null;
    const isBusy = state.tunnelBusyKeys.has(key);

    const card = el("div", ps.needsApproval ? "row-card row-card-amber" : "row-card");
    const main = el("div", "row-main");
    const left = el("div", "row-left");
    const titleLine = el("div", "row-title-line");

    titleLine.appendChild(el("span", "row-title", ps.name));
    titleLine.appendChild(makeBadge("gold", formatProtoBadge(ps.proto, ps.ports), false));
    titleLine.appendChild(makeBadge(ps.online ? "green" : "muted", ps.online ? "Online" : "Offline", true));

    if (ps.needsApproval) {
      titleLine.appendChild(makeBadge("amber", "Needs approval", false));
    } else if (pen.penLockEnabled && !ps.penLockVerified) {
      const unv = makeBadge("muted", "Unverified", false);
      unv.title = "Not verified by Pen Lock yet";
      titleLine.appendChild(unv);
    }

    if (tunnel && tunnel.status === "active") {
      const rtt = Math.max(0, Math.round(tunnel.latencyMs || 0));
      titleLine.appendChild(makeBadge("green", "Direct P2P · " + rtt + " ms", true));
    } else if (tunnel && tunnel.status === "reconnecting") {
      titleLine.appendChild(makeBadge("amber", "Reconnecting…", true));
    } else if (isTunnelLost) {
      titleLine.appendChild(makeBadge("red", "Direct connection lost", false));
    }
    left.appendChild(titleLine);

    const meta = el("div", "row-meta");
    const metaParts = [];
    if (ps.note) metaParts.push(ps.note);
    if (ps.deviceName) metaParts.push(ps.deviceName);
    if (ps.member) metaParts.push("run by " + ps.member);
    if (metaParts.length) {
      meta.appendChild(el("span", "", metaParts.join(" · ")));
      left.appendChild(meta);
    }

    if (isTunnelActive && tunnel.localAddr) {
      const addrRow = el("div", "tunnel-addr-row");
      addrRow.appendChild(el("span", "muted", "Connect in game to:"));
      addrRow.appendChild(el("code", "tunnel-addr-code", tunnel.localAddr));
      if (Array.isArray(tunnel.localPorts) && tunnel.localPorts.length > 1) {
        addrRow.appendChild(el("span", "muted", "(ports " + formatPortRange(tunnel.localPorts) + ")"));
      }
      left.appendChild(addrRow);
    }

    const activeErr = localErr || (isTunnelLost ? { code: tunnel.code || "direct_connection_lost", message: tunnel.error || "Direct connection lost" } : null);
    if (activeErr && activeErr.message) {
      const errBox = el("div", "callout callout-red port-share-err");
      errBox.setAttribute("role", "alert");
      const heading =
        activeErr.code === "direct_connection_required"
          ? "Direct connection required"
          : activeErr.code === "direct_connection_lost" || isTunnelLost
            ? "Direct connection lost"
            : "Could not start tunnel";
      errBox.appendChild(el("strong", "", heading));
      errBox.appendChild(el("span", "", activeErr.message));
      left.appendChild(errBox);
    }

    const right = el("div", "row-right");
    if (ps.needsApproval) {
      const approveBtn = el("button", "btn btn-primary btn-sm", "Approve");
      approveBtn.type = "button";
      if (!canSign) {
        approveBtn.disabled = true;
        approveBtn.title = "Use your main device with Pen Lock signing enabled to approve.";
      } else {
        approveBtn.addEventListener("click", () => {
          openApprovePortShareModal(ps);
        });
      }
      right.appendChild(approveBtn);
    } else if (!hidePlay) {
      if (isTunnelActive) {
        if (tunnel.localAddr) {
          const copyLabel = "Copy " + tunnel.localAddr;
          const copyBtn = el("button", "btn btn-secondary btn-sm", copyLabel);
          copyBtn.type = "button";
          copyBtn.addEventListener("click", () => copyText(tunnel.localAddr, copyBtn, copyLabel));
          right.appendChild(copyBtn);
        }
        const stopBtn = el("button", "btn btn-secondary btn-sm", isBusy ? "Stopping…" : "Stop");
        stopBtn.type = "button";
        stopBtn.disabled = isBusy;
        stopBtn.addEventListener("click", async () => {
          state.tunnelBusyKeys.add(key);
          stopBtn.disabled = true;
          stopBtn.textContent = "Stopping…";
          try {
            const payload = { name: ps.name };
            if (ps.subpen) payload.subpen = ps.subpen;
            await apiPost(penAPI("/tunnels/stop"), payload);
            delete state.tunnelErrors[key];
            showToast("Stopped local tunnel for " + ps.name + ".");
            await refreshCurrentPen(true);
          } catch (err) {
            showToast("Could not stop tunnel: " + err.message, { isError: true });
          } finally {
            state.tunnelBusyKeys.delete(key);
            renderCurrentPortSharesViews();
          }
        });
        right.appendChild(stopBtn);
      } else {
        const playBtn = el("button", "btn btn-primary btn-sm", isBusy ? "Connecting…" : "Play");
        playBtn.type = "button";
        playBtn.disabled = isBusy || !ps.online;
        if (!ps.online) {
          playBtn.title = "Server is offline.";
        }
        playBtn.addEventListener("click", async () => {
          state.tunnelBusyKeys.add(key);
          delete state.tunnelErrors[key];
          playBtn.disabled = true;
          playBtn.textContent = "Connecting…";
          try {
            const payload = { name: ps.name };
            if (ps.subpen) payload.subpen = ps.subpen;
            const started = await apiPost(penAPI("/tunnels/start"), payload);
            delete state.tunnelErrors[key];
            if (state.overview && Array.isArray(state.overview.port_shares)) {
              const targetRaw = state.overview.port_shares.find(
                (item) =>
                  item &&
                  String(item.name || "").trim().toLowerCase() === ps.name &&
                  String(item.subpen || "").trim().toLowerCase() === ps.subpen
              );
              if (targetRaw && started) {
                targetRaw.tunnel = started;
              }
            }
            const addr = (started && started.local_addr) || "";
            showToast(addr ? "Direct P2P ready at " + addr : "Direct P2P tunnel started for " + ps.name + ".");
            await refreshCurrentPen(true);
          } catch (err) {
            const errCode = (err && err.data && err.data.code) || "";
            state.tunnelErrors[key] = {
              code: errCode,
              message: err.message || "Could not start direct P2P tunnel.",
            };
            showToast(
              errCode === "direct_connection_required"
                ? "Direct connection required for " + ps.name + "."
                : "Could not start tunnel: " + err.message,
              { isError: true, durationMs: 9000 }
            );
          } finally {
            state.tunnelBusyKeys.delete(key);
            renderCurrentPortSharesViews();
          }
        });
        right.appendChild(playBtn);
      }
    }

    if (ps.canManage) {
      const removeBtn = el("button", "btn btn-danger btn-sm", "Remove");
      removeBtn.type = "button";
      removeBtn.addEventListener("click", async () => {
        if (!pressTwice("rm-port-share:" + key, removeBtn, "Click again to remove")) {
          return;
        }
        removeBtn.disabled = true;
        removeBtn.textContent = "Removing…";
        try {
          const payload = { name: ps.name };
          if (ps.id > 0) payload.id = ps.id;
          if (ps.subpen) payload.subpen = ps.subpen;
          await apiPost(penAPI("/remove-port-share"), payload);
          delete state.tunnelErrors[key];
          showToast("Removed " + ps.name + ".");
          await refreshCurrentPen(true);
        } catch (err) {
          showToast("Could not remove port share: " + err.message, { isError: true });
          removeBtn.disabled = false;
          removeBtn.textContent = "Remove";
        }
      });
      right.appendChild(removeBtn);
    }

    main.appendChild(left);
    main.appendChild(right);
    card.appendChild(main);
    return card;
  }

  function renderHomePortShares(portShares) {
    if (!els.homePortSharesSection || !els.homePortSharesList) return;
    const parentPortShares = (Array.isArray(portShares) ? portShares : [])
      .filter((ps) => !ps.subpen)
      .sort((a, b) => Number(b.needsApproval) - Number(a.needsApproval) || a.name.localeCompare(b.name));
    els.homePortSharesList.replaceChildren();
    els.homePortSharesSection.hidden = parentPortShares.length === 0;
    parentPortShares.forEach((ps) => {
      els.homePortSharesList.appendChild(buildPortShareCard(ps, { hidePlay: false }));
    });
  }

  function renderCurrentPortSharesViews() {
    if (!state.overview) return;
    const portShares = getNormalizedPortShares();
    renderHomePortShares(portShares);
    if (state.activeView === "subpen") {
      renderSubPenView();
    }
  }

  function renderHome(machines, sites, subpens, portShares) {
    // 1. Servers summary (clutter-free, no pending wall or modals)
    els.homeServersList.replaceChildren();
    if (!machines.length) {
      const empty = el("div", "empty-state");
      empty.appendChild(
        el(
          "span",
          "",
          "No servers connected yet. Connect an always-on computer to share its folders and apps with your pen."
        )
      );
      const btn = el("button", "btn btn-primary", "Connect a server →");
      btn.type = "button";
      btn.addEventListener("click", () => setActiveView("servers"));
      empty.appendChild(btn);
      els.homeServersList.appendChild(empty);
    } else {
      machines.forEach((m) => {
        els.homeServersList.appendChild(buildServerCard(m, { showManageActions: false }));
      });
    }

    // 2. Shared with everyone in <pen> (strictly parent-pen shares; never mix restricted sub-pen shares)
    const pen = getPenInfo();
    if (els.sitesHeading) {
      els.sitesHeading.textContent = pen.shortName
        ? "Shared with everyone in " + pen.shortName
        : "Shared with everyone in this pen";
    }
    const parentSites = (Array.isArray(sites) ? sites : []).filter((s) => !s.subpen);
    renderSitesList(parentSites);

    // 2B. Games & Ports (parent-pen port shares)
    const normalizedPortShares = Array.isArray(portShares) ? portShares : getNormalizedPortShares();
    renderHomePortShares(normalizedPortShares);

    // 3. Sub-pens summary grid
    renderHomeSubPens(Array.isArray(subpens) ? subpens : getSubPens(), sites, normalizedPortShares);
  }

  function renderHomeSubPens(subpens, sites, portShares) {
    if (!els.homeSubpensSection || !els.homeSubpensGrid) return;
    const me = getMeInfo();
    const pen = getPenInfo();
    const list = Array.isArray(subpens) ? subpens : [];
    const showSection = list.length > 0 || me.isOwner;
    els.homeSubpensSection.hidden = !showSection;
    if (!showSection) {
      els.homeSubpensGrid.replaceChildren();
      return;
    }

    const canCreate = canCreateOrDeleteSubPen();
    const nonSignerTip = "Use your main device with Pen Lock signing enabled to create sub-pens.";
    if (els.homeSubpenNewBtn) {
      els.homeSubpenNewBtn.hidden = !me.isOwner;
      els.homeSubpenNewBtn.disabled = !canCreate;
      els.homeSubpenNewBtn.title = canCreate ? "" : nonSignerTip;
    }

    els.homeSubpensGrid.replaceChildren();
    if (!list.length) {
      const empty = el("div", "empty-state");
      empty.appendChild(
        el(
          "span",
          "",
          "No sub-pens yet. Create a sub-pen to share folders or apps with a subset of people in " +
            (pen.shortName || "this pen") +
            "."
        )
      );
      if (me.isOwner) {
        const createBtn = el("button", "btn btn-primary btn-sm", "+ New sub-pen");
        createBtn.type = "button";
        createBtn.disabled = !canCreate;
        createBtn.title = canCreate ? "" : nonSignerTip;
        createBtn.addEventListener("click", openCreateSubPenModal);
        empty.appendChild(createBtn);
      }
      els.homeSubpensGrid.appendChild(empty);
      return;
    }

    const siteList = Array.isArray(sites) ? sites : [];
    const portShareList = Array.isArray(portShares) ? portShares : [];
    list.forEach((sp) => {
      const pendingFromSites = siteList.filter((s) => s.subpen === sp.slug && s.needsSiteApproval).length;
      const pendingFromPortShares = portShareList.filter((ps) => ps.subpen === sp.slug && ps.needsApproval).length;
      const pendingCount = Math.max(sp.pendingSiteCount || 0, pendingFromSites + pendingFromPortShares);

      const card = el("button", "subpen-card");
      card.type = "button";
      card.addEventListener("click", () => openSubPenView(sp.slug));

      const top = el("div", "subpen-card-top");
      top.appendChild(el("span", "subpen-card-title", sp.displayName));

      const badges = el("div", "subpen-card-badges");
      if (pendingCount > 0) {
        badges.appendChild(makeBadge("amber", pendingCount + " pending", false));
      }
      if (!sp.isMember) {
        badges.appendChild(makeBadge("muted", "Not a member", false));
      }
      if (badges.childNodes.length > 0) {
        top.appendChild(badges);
      }
      card.appendChild(top);

      card.appendChild(el("div", "subpen-card-slug", sp.slug));
      if (sp.description) {
        card.appendChild(el("div", "subpen-card-desc", sp.description));
      }
      const statsText =
        sp.memberCount +
        (sp.memberCount === 1 ? " person" : " people") +
        " · " +
        sp.shareCount +
        (sp.shareCount === 1 ? " share" : " shares");
      card.appendChild(el("div", "subpen-card-stats", statsText));
      els.homeSubpensGrid.appendChild(card);
    });
  }

  function buildSiteCard(s, opts) {
    const o = opts || {};
    const pen = getPenInfo();
    const canSign = canPerformPenLockSigning();
    const hideOpenLink = Boolean(o.hideOpenLink);
    const subpenSlug = String(o.subpenSlug || "").trim().toLowerCase();

    const card = el("div", s.needsSiteApproval ? "row-card row-card-amber" : "row-card");
    const main = el("div", "row-main");
    const left = el("div", "row-left");
    const titleLine = el("div", "row-title-line");

    let displayLabel = s.shortName || s.fqdn;
    if (s.note && s.isPrivate) {
      displayLabel = s.note;
    } else if (subpenSlug && s.shortName && s.shortName.toLowerCase().endsWith("." + subpenSlug)) {
      displayLabel = s.shortName.slice(0, s.shortName.length - subpenSlug.length - 1);
    }

    const linkNode = !hideOpenLink ? makeSafeHttpsLink("row-title-link", displayLabel, s.url) : null;
    if (linkNode) {
      titleLine.appendChild(linkNode);
    } else {
      titleLine.appendChild(el("span", "row-title", displayLabel));
    }

    titleLine.appendChild(makeBadge(s.online ? "green" : "muted", s.online ? "Online" : "Offline", true));
    if (s.needsSiteApproval) {
      titleLine.appendChild(makeBadge("amber", "Needs approval", false));
    } else if (pen.penLockEnabled && !s.penLockVerified) {
      const unv = makeBadge("muted", "Unverified", false);
      unv.title = "Not verified by Pen Lock yet";
      titleLine.appendChild(unv);
    }
    left.appendChild(titleLine);

    const meta = el("div", "row-meta");
    if (s.url) meta.appendChild(el("span", "", s.url));
    if (s.note && !s.isPrivate) meta.appendChild(el("span", "", "· " + s.note));
    if (s.member) meta.appendChild(el("span", "", "· run by " + s.member));
    left.appendChild(meta);

    const right = el("div", "row-right");
    if (s.needsSiteApproval) {
      const approveBtn = el("button", "btn btn-primary btn-sm", "Approve site");
      approveBtn.type = "button";
      if (!canSign) {
        approveBtn.disabled = true;
        approveBtn.title = "Use your main device with Pen Lock signing enabled to approve.";
      } else {
        approveBtn.addEventListener("click", () => {
          openApproveSiteModal({
            fqdn: s.fqdn,
            serverTarget: s.serverTarget,
            serverName: s.deviceName || "",
            label: s.shortName || s.fqdn,
            reloadServers: false,
          });
        });
      }
      right.appendChild(approveBtn);
    } else if (!hideOpenLink) {
      const openA = makeSafeHttpsLink("btn btn-secondary btn-sm", "Open ↗", s.url);
      if (openA) right.appendChild(openA);
    }

    if (s.url) {
      const copyBtn = el("button", "btn btn-secondary btn-sm", "Copy URL");
      copyBtn.type = "button";
      copyBtn.addEventListener("click", () => copyText(s.url, copyBtn, "Copy URL"));
      right.appendChild(copyBtn);
    }

    let noteForm = null;
    if (s.shortName && s.canManage) {
      const editBtn = el("button", "btn btn-secondary btn-sm", "Edit note");
      editBtn.type = "button";
      noteForm = el("form", "inline-form");
      noteForm.hidden = true;
      const inp = el("input", "input-inline");
      inp.type = "text";
      inp.value = s.note;
      inp.placeholder = "Add a short friendly note";
      const saveBtn = el("button", "btn btn-primary btn-sm", "Save");
      saveBtn.type = "submit";
      const cancelBtn = el("button", "btn btn-secondary btn-sm", "Cancel");
      cancelBtn.type = "button";
      cancelBtn.addEventListener("click", () => {
        noteForm.hidden = true;
        state.editingInlineKey = "";
      });
      noteForm.appendChild(inp);
      noteForm.appendChild(saveBtn);
      noteForm.appendChild(cancelBtn);
      noteForm.addEventListener("submit", async (e) => {
        e.preventDefault();
        saveBtn.disabled = true;
        saveBtn.textContent = "Saving…";
        try {
          await apiPost(penAPI("/rename-site"), {
            short_name: s.shortName,
            note: inp.value.trim(),
          });
          state.editingInlineKey = "";
          showToast("Updated note.");
          await refreshCurrentPen(true);
        } catch (err) {
          showToast("Could not update note: " + err.message, { isError: true });
          saveBtn.disabled = false;
          saveBtn.textContent = "Save";
        }
      });
      editBtn.addEventListener("click", () => {
        const opening = noteForm.hidden;
        noteForm.hidden = !opening;
        state.editingInlineKey = opening ? "site:" + s.shortName : "";
        if (opening) {
          inp.value = s.note;
          inp.focus();
        }
      });
      right.appendChild(editBtn);
    }

    if (s.canManage) {
      const removeBtn = el("button", "btn btn-danger btn-sm", "Remove");
      removeBtn.type = "button";
      removeBtn.addEventListener("click", async () => {
        if (!pressTwice("rm-site:" + (s.fqdn || s.shortName), removeBtn, "Click again to remove")) {
          return;
        }
        removeBtn.disabled = true;
        removeBtn.textContent = "Removing…";
        try {
          const payload = {
            short_name: s.shortName,
            fqdn: s.fqdn,
          };
          if (s.removeDeviceID) payload.remove_device_id = s.removeDeviceID;
          await apiPost(penAPI("/remove-site"), payload);
          showToast("Removed " + (s.shortName || s.fqdn) + ".");
          await refreshCurrentPen(true);
        } catch (err) {
          showToast("Could not remove site: " + err.message, { isError: true });
          removeBtn.disabled = false;
          removeBtn.textContent = "Remove";
        }
      });
      right.appendChild(removeBtn);
    }

    main.appendChild(left);
    main.appendChild(right);
    card.appendChild(main);
    if (noteForm) card.appendChild(noteForm);
    return card;
  }

  function renderSitesList(sites) {
    els.sitesList.replaceChildren();
    if (!sites.length) {
      els.sitesList.appendChild(
        el(
          "div",
          "empty-state",
          "Nothing shared with everyone in this pen yet. Click any server above to share a folder or app."
        )
      );
      return;
    }

    sites.forEach((s) => {
      els.sitesList.appendChild(buildSiteCard(s, { hideOpenLink: false, subpenSlug: "" }));
    });
  }

  // --- Dedicated Sub-Pen View & Mutations ---

  function openServerForSubPen(slug) {
    const srv = findManageableServerForCurrentPen();
    if (!srv) {
      setActiveView("servers");
      return;
    }
    openMachineDetail(
      Object.assign({}, srv, {
        defaultTargetZone: state.activeZone,
        defaultTargetSubPen: slug,
      })
    );
  }

  function renderSubPenPeopleFeedback(slug) {
    if (!els.subpenPeopleFeedback) return;
    if (!state.subpenFeedback || state.subpenFeedback.slug !== slug || !state.subpenFeedback.text) {
      els.subpenPeopleFeedback.hidden = true;
      els.subpenPeopleFeedback.replaceChildren();
      return;
    }
    els.subpenPeopleFeedback.replaceChildren();
    els.subpenPeopleFeedback.appendChild(el("span", "", state.subpenFeedback.text));
    const actions = el("div", "panel-actions");
    const dismiss = el("button", "btn btn-secondary btn-sm", "Dismiss");
    dismiss.type = "button";
    dismiss.addEventListener("click", () => {
      state.subpenFeedback = null;
      els.subpenPeopleFeedback.hidden = true;
      els.subpenPeopleFeedback.replaceChildren();
    });
    actions.appendChild(dismiss);
    els.subpenPeopleFeedback.appendChild(actions);
    els.subpenPeopleFeedback.hidden = false;
  }

  function renderSubPenForceRemoveBox(slug) {
    if (!els.subpenForceRemoveBox) return;
    const pending = state.subpenPendingForceRemove;
    if (!pending || pending.slug !== slug) {
      els.subpenForceRemoveBox.hidden = true;
      els.subpenForceRemoveBox.replaceChildren();
      return;
    }

    els.subpenForceRemoveBox.replaceChildren();
    const shares = Array.isArray(pending.activeShares) ? pending.activeShares : [];
    const subject = pending.isSelf ? "You currently host" : pending.handle + " currently hosts";
    const countText =
      shares.length > 0
        ? shares.length + (shares.length === 1 ? " active share" : " active shares")
        : "active shares";
    els.subpenForceRemoveBox.appendChild(
      el(
        "div",
        "",
        subject +
          " " +
          countText +
          " in " +
          slug +
          ". Removing " +
          (pending.isSelf ? "yourself" : pending.handle) +
          " will stop those shares immediately:"
      )
    );

    if (shares.length > 0) {
      const shareChips = el("div", "subpen-force-shares");
      shares.forEach((sh) => {
        shareChips.appendChild(el("code", "", sh));
      });
      els.subpenForceRemoveBox.appendChild(shareChips);
    }

    const actions = el("div", "panel-actions");
    const forceBtn = el(
      "button",
      "btn btn-danger btn-danger-armed btn-sm",
      pending.isSelf ? "Leave & stop shares" : "Remove & stop shares"
    );
    forceBtn.type = "button";
    const cancelBtn = el("button", "btn btn-secondary btn-sm", "Cancel");
    cancelBtn.type = "button";
    cancelBtn.addEventListener("click", () => {
      state.subpenPendingForceRemove = null;
      renderSubPenForceRemoveBox(slug);
    });
    forceBtn.addEventListener("click", async () => {
      forceBtn.disabled = true;
      cancelBtn.disabled = true;
      forceBtn.textContent = pending.isSelf ? "Leaving…" : "Removing…";
      try {
        const res = await apiPost(penAPI("/subpens/remove-member"), {
          slug: pending.slug,
          handle: pending.handle,
          force: true,
        });
        state.subpenPendingForceRemove = null;
        const rel = Array.isArray(res && res.released_shares) ? res.released_shares.length : shares.length;
        const stoppedMsg = rel > 0 ? " Stopped " + rel + (rel === 1 ? " share." : " shares.") : "";
        showSubPenActionToast(
          (pending.isSelf ? "Left " + pending.slug + "." : "Removed " + pending.handle + " from " + pending.slug + ".") +
            stoppedMsg,
          res
        );
        await refreshCurrentPen(true);
        loadMyServers(true);
      } catch (err) {
        showToast("Could not remove " + pending.handle + ": " + err.message, { isError: true });
        forceBtn.disabled = false;
        cancelBtn.disabled = false;
        forceBtn.textContent = pending.isSelf ? "Leave & stop shares" : "Remove & stop shares";
      }
    });
    actions.appendChild(forceBtn);
    actions.appendChild(cancelBtn);
    els.subpenForceRemoveBox.appendChild(actions);
    els.subpenForceRemoveBox.hidden = false;
  }

  async function addSubPenMemberAction(slug, handle, role, triggerBtn, feedbackText) {
    const cleanSlug = String(slug || "").trim().toLowerCase();
    const cleanHandle = String(handle || "").trim().toLowerCase();
    if (!cleanSlug || !cleanHandle) return;
    if (els.subpenAddError) els.subpenAddError.hidden = true;
    const origLabel = triggerBtn ? triggerBtn.textContent : "";
    if (triggerBtn) {
      triggerBtn.disabled = true;
      triggerBtn.textContent = "Adding…";
    }
    try {
      const payload = { slug: cleanSlug, handle: cleanHandle };
      if (role) payload.role = role;
      const res = await apiPost(penAPI("/subpens/add-member"), payload);
      state.subpenFeedback = {
        slug: cleanSlug,
        text:
          feedbackText ||
          cleanHandle + " now has access to " + cleanSlug + " — no setup or code needed on their device.",
      };
      if (Array.isArray(res && res.warnings) && res.warnings.length > 0) {
        showSubPenActionToast("Added " + cleanHandle + " to " + cleanSlug + ".", res);
      }
      await refreshCurrentPen(true);
      loadMyServers(true);
    } catch (err) {
      if (els.subpenAddError) {
        els.subpenAddError.textContent = err.message;
        els.subpenAddError.hidden = false;
      }
      showToast("Could not add " + cleanHandle + ": " + err.message, { isError: true });
      if (triggerBtn) {
        triggerBtn.disabled = false;
        triggerBtn.textContent = origLabel;
      }
    }
  }

  async function removeSubPenMemberAction(slug, handle, isSelf, triggerBtn) {
    const cleanSlug = String(slug || "").trim().toLowerCase();
    const cleanHandle = String(handle || "").trim().toLowerCase();
    if (!cleanSlug || !cleanHandle) return;
    const origLabel = triggerBtn ? triggerBtn.textContent : "";
    if (triggerBtn) {
      triggerBtn.disabled = true;
      triggerBtn.textContent = isSelf ? "Leaving…" : "Removing…";
    }
    try {
      const res = await apiPost(penAPI("/subpens/remove-member"), {
        slug: cleanSlug,
        handle: cleanHandle,
      });
      state.subpenPendingForceRemove = null;
      showSubPenActionToast(isSelf ? "Left " + cleanSlug + "." : "Removed " + cleanHandle + " from " + cleanSlug + ".", res);
      await refreshCurrentPen(true);
      loadMyServers(true);
    } catch (err) {
      if (err.status === 409 && err.data && err.data.code === "member_has_subpen_shares") {
        state.subpenPendingForceRemove = {
          slug: cleanSlug,
          handle: cleanHandle,
          isSelf: Boolean(isSelf),
          activeShares: Array.isArray(err.data.active_shares) ? err.data.active_shares : [],
        };
        renderSubPenForceRemoveBox(cleanSlug);
      } else {
        showToast("Could not remove " + cleanHandle + ": " + err.message, { isError: true });
      }
      if (triggerBtn) {
        triggerBtn.disabled = false;
        triggerBtn.textContent = origLabel;
      }
    }
  }

  function renderSubPenAddPicker(sp) {
    if (!els.subpenAddMemberWrap || !els.subpenAddPicker) return;
    const pen = getPenInfo();
    const me = getMeInfo();
    const showPicker = me.isOwner || (sp.isMember && sp.myRole === "admin");
    els.subpenAddMemberWrap.hidden = !showPicker;
    if (!showPicker) {
      els.subpenAddPicker.replaceChildren();
      return;
    }

    if (els.subpenAddHeading) {
      els.subpenAddHeading.textContent = "Add from " + (pen.shortName || "this pen");
    }
    if (els.subpenAddError) els.subpenAddError.hidden = true;

    const canMutate = canMutateSubPenMembership(sp);
    if (els.subpenAddNonSignerNote) {
      if (!canMutate && pen.penLockEnabled) {
        els.subpenAddNonSignerNote.textContent = me.isOwner
          ? "Use your main device with Pen Lock signing enabled to add or remove sub-pen members."
          : "Only a pen owner on a signing device can change sub-pen membership while Pen Lock is enabled.";
        els.subpenAddNonSignerNote.hidden = false;
      } else {
        els.subpenAddNonSignerNote.hidden = true;
      }
    }

    const ov = state.overview || {};
    const parentMembers = Array.isArray(ov.members) ? ov.members : [];
    const existingHandles = new Set(sp.members.map((m) => m.handle.toLowerCase()));
    const eligible = parentMembers
      .filter((m) => {
        const h = String((m && m.handle) || "").trim().toLowerCase();
        if (!h || existingHandles.has(h)) return false;
        const st = String((m && m.status) || "active").trim().toLowerCase();
        return st === "active";
      })
      .sort((a, b) => String(a.handle || "").localeCompare(String(b.handle || "")));

    els.subpenAddPicker.replaceChildren();
    if (!eligible.length) {
      if (els.subpenMemberSearchWrap) els.subpenMemberSearchWrap.hidden = true;
      els.subpenAddPicker.className = "member-chip-grid";
      els.subpenAddPicker.appendChild(
        el(
          "span",
          "muted",
          parentMembers.length > 0
            ? "Everyone in " + (pen.shortName || "this pen") + " is already in " + sp.slug + "."
            : "No other active members available to add."
        )
      );
      return;
    }

    const nonSignerTip = "Use your main device with Pen Lock signing enabled to add members.";
    if (eligible.length <= 12) {
      if (els.subpenMemberSearchWrap) els.subpenMemberSearchWrap.hidden = true;
      state.subpenMemberSearch = "";
      els.subpenAddPicker.className = "member-chip-grid";
      eligible.forEach((m) => {
        const handle = String(m.handle || "").trim().toLowerCase();
        const chip = el("button", "member-chip", "+ " + handle);
        chip.type = "button";
        chip.disabled = !canMutate;
        if (!canMutate) chip.title = nonSignerTip;
        chip.addEventListener("click", () => addSubPenMemberAction(sp.slug, handle, "", chip));
        els.subpenAddPicker.appendChild(chip);
      });
      return;
    }

    // > 12 eligible parent members: compact live search input + filtered list
    if (els.subpenMemberSearchWrap) els.subpenMemberSearchWrap.hidden = false;
    if (els.subpenMemberSearch && els.subpenMemberSearch.value !== state.subpenMemberSearch) {
      els.subpenMemberSearch.value = state.subpenMemberSearch;
    }
    const q = state.subpenMemberSearch.trim().toLowerCase();
    const filtered = q ? eligible.filter((m) => String(m.handle || "").toLowerCase().includes(q)) : eligible;

    els.subpenAddPicker.className = "member-search-list";
    if (!filtered.length) {
      els.subpenAddPicker.appendChild(el("div", "muted", 'No matching members for "' + state.subpenMemberSearch.trim() + '".'));
      return;
    }
    filtered.forEach((m) => {
      const handle = String(m.handle || "").trim().toLowerCase();
      const row = el("div", "row-card");
      const main = el("div", "row-main");
      const left = el("div", "row-left");
      const titleLine = el("div", "row-title-line");
      titleLine.appendChild(el("span", "row-title", handle));
      const pRole = String(m.role || "member").toLowerCase();
      if (pRole === "owner") titleLine.appendChild(makeBadge("gold", "Owner", false));
      else if (pRole === "admin") titleLine.appendChild(makeBadge("amber", "Admin", false));
      left.appendChild(titleLine);

      const right = el("div", "row-right");
      const addBtn = el("button", "btn btn-secondary btn-sm", "+ Add");
      addBtn.type = "button";
      addBtn.disabled = !canMutate;
      if (!canMutate) addBtn.title = nonSignerTip;
      addBtn.addEventListener("click", () => addSubPenMemberAction(sp.slug, handle, "", addBtn));
      right.appendChild(addBtn);

      main.appendChild(left);
      main.appendChild(right);
      row.appendChild(main);
      els.subpenAddPicker.appendChild(row);
    });
  }

  function syncSubPenDeleteMatch() {
    if (!els.subpenDeleteSubmitBtn || !els.subpenDeleteInput) return;
    const target = state.subpenDeleteTarget;
    if (!target || !canCreateOrDeleteSubPen()) {
      els.subpenDeleteSubmitBtn.disabled = true;
      return;
    }
    const val = els.subpenDeleteInput.value.trim().toLowerCase();
    els.subpenDeleteSubmitBtn.disabled = val !== target;
  }

  function resetSubPenDeleteForm() {
    state.subpenDeleteOpen = false;
    state.subpenDeleteForce = false;
    state.subpenDeleteShownShareCount = 0;
    if (els.subpenDeleteForm) els.subpenDeleteForm.hidden = true;
    if (els.subpenDeleteOpenRow) els.subpenDeleteOpenRow.hidden = false;
    if (els.subpenDeleteError) els.subpenDeleteError.hidden = true;
    if (els.subpenDeleteInput) els.subpenDeleteInput.value = "";
    syncSubPenDeleteMatch();
  }

  function renderSubPenView() {
    if (!els.viewSubpen) return;
    const sp = findSubPen(state.activeSubPenSlug);
    if (!sp) {
      if (state.activeView === "subpen") {
        setActiveView("home");
      }
      return;
    }

    const pen = getPenInfo();
    const me = getMeInfo();
    const ov = state.overview || {};
    const allSites = (Array.isArray(ov.sites) ? ov.sites : []).map((s) => normalizeSite(s, pen.zone));
    const subpenSites = allSites
      .filter((s) => s.subpen === sp.slug)
      .sort((a, b) => Number(b.needsSiteApproval) - Number(a.needsSiteApproval));

    // Breadcrumb & Header
    if (els.subpenBreadcrumbPen) els.subpenBreadcrumbPen.textContent = pen.shortName || pen.zone || "pen";
    if (els.subpenBreadcrumbSlug) els.subpenBreadcrumbSlug.textContent = sp.slug;
    if (els.subpenTitle) els.subpenTitle.textContent = sp.displayName;
    if (els.subpenSlugBadge) {
      els.subpenSlugBadge.textContent = sp.slug;
      els.subpenSlugBadge.hidden = sp.displayName === sp.slug;
    }
    if (els.subpenLockPill) els.subpenLockPill.hidden = !pen.penLockEnabled;

    if (els.subpenRoleBadgeSlot) {
      els.subpenRoleBadgeSlot.replaceChildren();
      if (!sp.isMember) {
        els.subpenRoleBadgeSlot.appendChild(makeBadge("muted", "Not a member", false));
      } else if (sp.myRole === "admin") {
        els.subpenRoleBadgeSlot.appendChild(makeBadge("amber", "Admin", false));
      } else {
        els.subpenRoleBadgeSlot.appendChild(makeBadge("muted", "Member", false));
      }
    }

    if (els.subpenDescription) {
      els.subpenDescription.textContent = sp.description || "";
      els.subpenDescription.hidden = !sp.description;
    }

    // Header actions: Share into <slug> & Edit details
    const manageableServer = findManageableServerForCurrentPen();
    const canShare = canShareIntoSubPen(sp);
    const eligibleToSeeShareCTA = Boolean(manageableServer) && (sp.isMember || me.isOwner);
    if (els.subpenShareBtn) {
      els.subpenShareBtn.hidden = !eligibleToSeeShareCTA;
      els.subpenShareBtn.textContent = "Share into " + sp.slug;
      els.subpenShareBtn.disabled = !canShare;
      els.subpenShareBtn.title = canShare
        ? ""
        : "Use your main device with Pen Lock signing enabled to share into this sub-pen.";
    }

    const canEdit = canEditSubPenDetails(sp);
    if (els.subpenEditToggleBtn) {
      els.subpenEditToggleBtn.hidden = !canEdit;
      els.subpenEditToggleBtn.textContent = state.subpenEditOpen ? "Close edit" : "Edit details";
    }
    if (els.subpenEditForm) {
      els.subpenEditForm.hidden = !(canEdit && state.subpenEditOpen);
    }

    // Owner-not-member callout
    if (els.subpenNotMemberCallout) {
      const showNotMember = !sp.isMember && me.isOwner;
      els.subpenNotMemberCallout.hidden = !showNotMember;
      if (showNotMember) {
        if (els.subpenNotMemberText) {
          els.subpenNotMemberText.textContent =
            "You manage " +
            sp.slug +
            " as pen owner, but you aren't a member — its shares aren't accessible from your devices.";
        }
        if (els.subpenJoinBtn) {
          const canJoin = canMutateSubPenMembership(sp);
          els.subpenJoinBtn.textContent = "Join " + sp.slug;
          els.subpenJoinBtn.disabled = !canJoin;
          els.subpenJoinBtn.title = canJoin
            ? ""
            : "Use your main device with Pen Lock signing enabled to join this sub-pen.";
        }
      }
    }

    // Section 1: Shared in <slug>
    if (els.subpenSharesHeading) els.subpenSharesHeading.textContent = "Shared in " + sp.slug;
    if (els.subpenSharesSub) {
      els.subpenSharesSub.textContent = pen.zone
        ? "Available only to members at https://<name>." + sp.slug + "." + pen.zone + "/"
        : "Private folders and apps scoped to this sub-pen.";
    }

    els.subpenSharesList.replaceChildren();
    const pendingSites = subpenSites.filter((s) => s.needsSiteApproval);
    const activeSites = subpenSites.filter((s) => !s.needsSiteApproval);

    if (!sp.isMember) {
      pendingSites.forEach((s) => {
        els.subpenSharesList.appendChild(buildSiteCard(s, { hideOpenLink: true, subpenSlug: sp.slug }));
      });
      if (activeSites.length > 0) {
        activeSites.forEach((s) => {
          els.subpenSharesList.appendChild(buildSiteCard(s, { hideOpenLink: true, subpenSlug: sp.slug }));
        });
      } else if (sp.shareCount > 0) {
        const summary = el(
          "div",
          "empty-state",
          sp.shareCount +
            (sp.shareCount === 1 ? " active share" : " active shares") +
            " in " +
            sp.slug +
            ". Join " +
            sp.slug +
            " above to open shares from your devices."
        );
        els.subpenSharesList.appendChild(summary);
      } else if (!pendingSites.length) {
        const empty = el("div", "empty-state");
        empty.appendChild(el("span", "", "Nothing shared in " + sp.slug + " yet."));
        if (manageableServer && canShare) {
          const cta = el("button", "btn btn-primary btn-sm", "Share from " + manageableServer.displayName + " →");
          cta.type = "button";
          cta.addEventListener("click", () => openServerForSubPen(sp.slug));
          empty.appendChild(cta);
        } else if (!manageableServer) {
          const cta = el("button", "btn btn-secondary btn-sm", "Connect a server →");
          cta.type = "button";
          cta.addEventListener("click", () => setActiveView("servers"));
          empty.appendChild(cta);
        }
        els.subpenSharesList.appendChild(empty);
      }
    } else if (!subpenSites.length) {
      const empty = el("div", "empty-state");
      empty.appendChild(el("span", "", "Nothing shared in " + sp.slug + " yet."));
      if (manageableServer) {
        const cta = el("button", "btn btn-primary btn-sm", "Share from " + manageableServer.displayName + " →");
        cta.type = "button";
        cta.disabled = !canShare;
        cta.title = canShare ? "" : "Use your main device with Pen Lock signing enabled to share into this sub-pen.";
        cta.addEventListener("click", () => openServerForSubPen(sp.slug));
        empty.appendChild(cta);
      } else {
        const cta = el("button", "btn btn-secondary btn-sm", "Connect a server →");
        cta.type = "button";
        cta.addEventListener("click", () => setActiveView("servers"));
        empty.appendChild(cta);
      }
      els.subpenSharesList.appendChild(empty);
    } else {
      subpenSites.forEach((s) => {
        els.subpenSharesList.appendChild(buildSiteCard(s, { hideOpenLink: false, subpenSlug: sp.slug }));
      });
    }

    // Section 1B: Games & Ports in <slug>
    if (els.subpenPortSharesSection && els.subpenPortSharesList) {
      const subpenPortShares = getNormalizedPortShares()
        .filter((ps) => ps.subpen === sp.slug)
        .sort((a, b) => Number(b.needsApproval) - Number(a.needsApproval) || a.name.localeCompare(b.name));
      els.subpenPortSharesList.replaceChildren();
      els.subpenPortSharesSection.hidden = subpenPortShares.length === 0;
      if (els.subpenPortSharesSub) {
        els.subpenPortSharesSub.textContent =
          "Direct peer-to-peer game servers and TCP/UDP ports scoped to " + sp.slug + ".";
      }
      subpenPortShares.forEach((ps) => {
        els.subpenPortSharesList.appendChild(buildPortShareCard(ps, { hidePlay: !sp.isMember }));
      });
    }

    // Section 2: People in <slug>
    if (els.subpenPeopleHeading) {
      els.subpenPeopleHeading.textContent = "People in " + sp.slug + " (" + sp.memberCount + ")";
    }
    if (els.subpenLeaveBtn) {
      const showLeave = sp.isMember && (!pen.penLockEnabled || me.isOwner);
      const canLeave = canRemoveSpecificSubPenMember(sp, me.handle, sp.myRole);
      els.subpenLeaveBtn.hidden = !showLeave;
      els.subpenLeaveBtn.textContent = "Leave " + sp.slug;
      els.subpenLeaveBtn.disabled = !canLeave;
      els.subpenLeaveBtn.title = canLeave
        ? ""
        : "Use your main device with Pen Lock signing enabled to leave this sub-pen.";
    }

    renderSubPenPeopleFeedback(sp.slug);
    renderSubPenForceRemoveBox(sp.slug);

    els.subpenMembersList.replaceChildren();
    if (!sp.members.length) {
      els.subpenMembersList.appendChild(
        el("div", "empty-state", "No members in " + sp.slug + " yet.")
      );
    } else {
      sp.members.forEach((m) => {
        const isSelf = Boolean(me.handle && m.handle === me.handle.toLowerCase());
        const parentRole = getParentMemberRole(m.handle);

        const card = el("div", "row-card");
        const main = el("div", "row-main");
        const left = el("div", "row-left");
        const titleLine = el("div", "row-title-line");

        titleLine.appendChild(el("span", "row-title", m.handle));
        titleLine.appendChild(
          makeBadge(m.role === "admin" ? "amber" : "muted", m.role === "admin" ? "Admin" : "Member", false)
        );
        if (parentRole === "owner") {
          titleLine.appendChild(makeBadge("gold", "Pen owner", false));
        }
        if (isSelf) {
          titleLine.appendChild(makeBadge("green", "You", false));
        }
        left.appendChild(titleLine);

        const right = el("div", "row-right");
        if (me.isOwner) {
          const canSetRole = canCreateOrDeleteSubPen();
          const nextRole = m.role === "admin" ? "member" : "admin";
          const roleBtn = el(
            "button",
            "btn btn-secondary btn-sm",
            m.role === "admin" ? "Make member" : "Make admin"
          );
          roleBtn.type = "button";
          if (!canSetRole) {
            roleBtn.disabled = true;
            roleBtn.title = "Use your main device with Pen Lock signing enabled to change sub-pen roles.";
          } else {
            roleBtn.addEventListener("click", async () => {
              roleBtn.disabled = true;
              roleBtn.textContent = "Updating…";
              try {
                const res = await apiPost(penAPI("/subpens/set-role"), {
                  slug: sp.slug,
                  handle: m.handle,
                  role: nextRole,
                });
                showSubPenActionToast("Updated " + m.handle + " to " + nextRole + " in " + sp.slug + ".", res);
                await refreshCurrentPen(true);
              } catch (err) {
                showToast("Could not update role: " + err.message, { isError: true });
                roleBtn.disabled = false;
                roleBtn.textContent = m.role === "admin" ? "Make member" : "Make admin";
              }
            });
          }
          right.appendChild(roleBtn);
        }

        if (!isSelf) {
          const canRemove = canRemoveSpecificSubPenMember(sp, m.handle, m.role);
          const showDisabledRemove = !canRemove && me.isOwner && pen.penLockEnabled;
          if (canRemove || showDisabledRemove) {
            const rmBtn = el("button", "btn btn-danger btn-sm", "Remove");
            rmBtn.type = "button";
            if (!canRemove) {
              rmBtn.disabled = true;
              rmBtn.title = "Use your main device with Pen Lock signing enabled to remove members.";
            } else {
              rmBtn.addEventListener("click", async () => {
                if (!pressTwice("rm-sp-member:" + sp.slug + ":" + m.handle, rmBtn, "Click again to remove")) {
                  return;
                }
                await removeSubPenMemberAction(sp.slug, m.handle, false, rmBtn);
              });
            }
            right.appendChild(rmBtn);
          }
        }

        main.appendChild(left);
        main.appendChild(right);
        card.appendChild(main);
        els.subpenMembersList.appendChild(card);
      });
    }

    renderSubPenAddPicker(sp);

    if (els.subpenPeopleFooter) {
      const penLabel = pen.shortName || "this pen";
      els.subpenPeopleFooter.textContent =
        "People must already be in " +
        penLabel +
        ". Removing someone from " +
        penLabel +
        " automatically removes them from " +
        sp.slug +
        ".";
    }

    // Section 3: Danger Zone (Owner only)
    if (els.subpenDeleteSection) {
      if (!me.isOwner) {
        els.subpenDeleteSection.hidden = true;
        state.subpenDeleteTarget = "";
        resetSubPenDeleteForm();
      } else {
        const slugChanged = state.subpenDeleteTarget !== sp.slug;
        state.subpenDeleteTarget = sp.slug;
        if (slugChanged) resetSubPenDeleteForm();

        const canDelete = canCreateOrDeleteSubPen();
        if (els.subpenDeleteHeading) els.subpenDeleteHeading.textContent = "Delete " + sp.slug;
        if (els.subpenDeleteLead) {
          els.subpenDeleteLead.textContent =
            "Permanently delete " + sp.displayName + " (" + sp.slug + ") and retire its slug forever.";
        }
        if (els.subpenDeleteBullets) {
          els.subpenDeleteBullets.replaceChildren();
          const addBullet = (txt) => els.subpenDeleteBullets.appendChild(el("li", "", txt));
          if (sp.shareCount > 0) {
            addBullet(
              sp.shareCount +
                (sp.shareCount === 1 ? " active share" : " active shares") +
                " in " +
                sp.slug +
                " will stop immediately and become unreachable."
            );
          } else {
            addBullet("No active shares are currently hosted in " + sp.slug + ".");
          }
          addBullet(
            "All " +
              sp.memberCount +
              (sp.memberCount === 1 ? " member" : " members") +
              " will lose access to " +
              sp.slug +
              " right away."
          );
          addBullet("The slug " + sp.slug + " is permanently retired and can never be reused.");
        }
        if (els.subpenDeleteOpenBtn) {
          els.subpenDeleteOpenBtn.textContent = "Delete " + sp.slug + "…";
          els.subpenDeleteOpenBtn.disabled = !canDelete;
          els.subpenDeleteOpenBtn.title = canDelete
            ? ""
            : "Use your main device with Pen Lock signing enabled to delete sub-pens.";
        }
        if (els.subpenDeleteLabel) els.subpenDeleteLabel.textContent = "Type " + sp.slug + " to confirm";
        if (els.subpenDeleteInput) els.subpenDeleteInput.placeholder = sp.slug;
        if (els.subpenDeleteSubmitBtn) {
          const forceCount = sp.shareCount > 0 || state.subpenDeleteForce;
          els.subpenDeleteSubmitBtn.textContent = forceCount
            ? sp.shareCount > 0
              ? "Delete & stop " + sp.shareCount + (sp.shareCount === 1 ? " share" : " shares")
              : "Delete & stop shares"
            : "Delete " + sp.slug;
        }
        syncSubPenDeleteMatch();
        els.subpenDeleteSection.hidden = false;
      }
    }
  }

  // --- Create Sub-Pen Modal ---

  function updateCreateSubPenUrlPreview() {
    if (!els.createSubpenUrlPreview || !els.createSubpenSlug) return;
    const pen = getPenInfo();
    const raw = els.createSubpenSlug.value.trim().toLowerCase();
    const err = raw ? validateSubPenSlugClient(raw) : "";
    if (err) {
      els.createSubpenUrlPreview.textContent = err;
      return;
    }
    els.createSubpenUrlPreview.textContent = pen.zone
      ? "Shares will live at https://<share>." + (raw || "<slug>") + "." + pen.zone + "/"
      : "Lowercase letters, numbers, and dashes (2–32 characters).";
  }

  function renderCreateSubPenMembersPicker() {
    if (!els.createSubpenMembersPicker) return;
    const me = getMeInfo();
    const ov = state.overview || {};
    const members = Array.isArray(ov.members) ? ov.members : [];
    const activeOthers = members
      .filter((m) => {
        const h = String((m && m.handle) || "").trim().toLowerCase();
        if (!h) return false;
        if (me.handle && h === me.handle.toLowerCase()) return false;
        const st = String((m && m.status) || "active").trim().toLowerCase();
        return st === "active";
      })
      .sort((a, b) => String(a.handle || "").localeCompare(String(b.handle || "")));

    if (els.createSubpenMemberFilterWrap) {
      els.createSubpenMemberFilterWrap.hidden = activeOthers.length <= 12;
    }
    const q = state.createSubPenMemberFilter.trim().toLowerCase();
    const visibleOthers = q
      ? activeOthers.filter((m) => String(m.handle || "").toLowerCase().includes(q))
      : activeOthers;

    els.createSubpenMembersPicker.replaceChildren();
    if (me.handle) {
      const selfChip = el("button", "member-chip member-chip-selected member-chip-locked", me.handle + " (Admin)");
      selfChip.type = "button";
      selfChip.disabled = true;
      selfChip.setAttribute("aria-pressed", "true");
      els.createSubpenMembersPicker.appendChild(selfChip);
    }

    visibleOthers.forEach((m) => {
      const handle = String(m.handle || "").trim().toLowerCase();
      const selected = state.createSubPenSelectedMembers.has(handle);
      const chip = el("button", selected ? "member-chip member-chip-selected" : "member-chip", (selected ? "✓ " : "+ ") + handle);
      chip.type = "button";
      chip.disabled = state.createSubPenInFlight;
      chip.setAttribute("aria-pressed", String(selected));
      chip.addEventListener("click", () => {
        if (state.createSubPenInFlight) return;
        if (state.createSubPenSelectedMembers.has(handle)) {
          state.createSubPenSelectedMembers.delete(handle);
        } else {
          state.createSubPenSelectedMembers.add(handle);
        }
        renderCreateSubPenMembersPicker();
      });
      els.createSubpenMembersPicker.appendChild(chip);
    });
  }

  function setCreateSubPenBusy(busy) {
    state.createSubPenInFlight = busy;
    if (els.createSubpenName) els.createSubpenName.disabled = busy;
    if (els.createSubpenSlug) els.createSubpenSlug.disabled = busy;
    if (els.createSubpenDesc) els.createSubpenDesc.disabled = busy;
    if (els.createSubpenMemberFilter) els.createSubpenMemberFilter.disabled = busy;
    if (els.createSubpenCancel) els.createSubpenCancel.disabled = busy;
    if (els.createSubpenClose) els.createSubpenClose.disabled = busy;
    if (els.createSubpenSubmit) {
      els.createSubpenSubmit.disabled = busy;
      els.createSubpenSubmit.textContent = busy ? "Creating…" : "Create sub-pen";
    }
    if (els.createSubpenMembersPicker) {
      els.createSubpenMembersPicker.querySelectorAll("button").forEach((b) => {
        if (!b.classList.contains("member-chip-locked")) {
          b.disabled = busy;
        }
      });
    }
  }

  function openCreateSubPenModal() {
    if (!els.createSubpenModal || !canCreateOrDeleteSubPen()) return;
    state.createSubPenSlugDirty = false;
    state.createSubPenSelectedMembers = new Set();
    state.createSubPenMemberFilter = "";
    if (els.createSubpenName) els.createSubpenName.value = "";
    if (els.createSubpenSlug) els.createSubpenSlug.value = "";
    if (els.createSubpenDesc) els.createSubpenDesc.value = "";
    if (els.createSubpenMemberFilter) els.createSubpenMemberFilter.value = "";
    if (els.createSubpenError) els.createSubpenError.hidden = true;
    setCreateSubPenBusy(false);
    updateCreateSubPenUrlPreview();
    renderCreateSubPenMembersPicker();
    els.createSubpenModal.hidden = false;
    if (els.createSubpenName) els.createSubpenName.focus();
  }

  function closeCreateSubPenModal() {
    setCreateSubPenBusy(false);
    if (els.createSubpenModal) els.createSubpenModal.hidden = true;
  }

  // --- Servers View (Pending + Inline Connect + Connected Servers) ---

  function resolveDownloadBases() {
    const pen = getPenInfo();
    const raw = pen.downloadBaseURL || pen.loginServer || "";
    const safe = safeHttpsURL(raw);
    if (!safe) return null;
    try {
      const u = new URL(safe);
      if (u.protocol !== "https:" || u.username || u.password) return null;
      const host = String(u.hostname || "").toLowerCase();
      if (!SAFE_ORIGIN_HOST_RE.test(host)) return null;
      const port = String(u.port || "");
      if (port && !/^[0-9]{1,5}$/.test(port)) return null;
      const gateOrigin = "https://" + host + (port ? ":" + port : "");
      const cleanPath = String(u.pathname || "").replace(/\/+$/, "");
      if (cleanPath && !SAFE_URL_PATH_RE.test(cleanPath)) return null;
      const dlBase = cleanPath && cleanPath !== "/" ? gateOrigin + cleanPath : gateOrigin + "/join/dl";
      return {
        gateOrigin: gateOrigin,
        dlBase: dlBase,
      };
    } catch (_err) {
      return null;
    }
  }

  function formatConnectCommand(code) {
    const clean = String(code || "").trim();
    if (!clean || !SAFE_CONNECT_TOKEN_RE.test(clean)) return "";
    if (state.connectOS === "win") {
      return '& "$env:USERPROFILE\\hogman.exe" join --server ' + clean;
    }
    return "hogman join --server " + clean;
  }

  function renderConnectCommand() {
    const cmd = formatConnectCommand(state.connectCode);
    if (els.connectCodeLabel) {
      els.connectCodeLabel.textContent =
        state.connectOS === "win"
          ? "Run this command in PowerShell (works once)"
          : "Run this command in Terminal (works once)";
    }
    els.connectCodeValue.textContent = cmd;
    els.connectCodeBox.hidden = !cmd;
    els.connectListeningRow.hidden = !cmd;
  }

  function getCurrentMachineCount() {
    const ov = state.overview;
    return ov && Array.isArray(ov.machines) ? ov.machines.length : 0;
  }

  function isConnectPanelExpanded(serverCount) {
    if (state.connectPanelExpanded !== null) {
      return state.connectPanelExpanded;
    }
    return Boolean(state.connectCode) || serverCount === 0;
  }

  function syncConnectPanelExpanded(serverCount) {
    const expanded = isConnectPanelExpanded(serverCount);
    els.connectServerBody.hidden = !expanded;
    els.connectServerToggle.setAttribute("aria-expanded", String(expanded));
    els.connectServerToggle.textContent = expanded ? "Hide" : "+ Connect a server";
  }

  function syncConnectControls() {
    const canConnect = canApproveOwnPenLockDevices();
    els.connectNonSignerNote.hidden = canConnect;
    els.connectCodeControls.hidden = !canConnect;
    els.connectGenCodeBtn.disabled = !canConnect || state.connectGenInFlight;
  }

  function renderConnectOSContent() {
    const isWin = state.connectOS === "win";
    els.connectOsUnix.classList.toggle("active", !isWin);
    els.connectOsUnix.setAttribute("aria-pressed", String(!isWin));
    els.connectOsWin.classList.toggle("active", isWin);
    els.connectOsWin.setAttribute("aria-pressed", String(isWin));

    els.connectInstallHint.textContent = isWin
      ? "Download Hogman for Windows, or run this one-line installer in PowerShell on that computer:"
      : "Download Hogman directly, or run this one-line installer in Terminal on that computer:";

    els.connectRunHint.textContent = isWin
      ? "Generate a one-time setup command, then paste and run it in PowerShell on that computer:"
      : "Generate a one-time setup command, then paste and run it in Terminal on that computer:";

    renderConnectCommand();

    els.connectDlGrid.replaceChildren();
    const bases = resolveDownloadBases();
    if (bases) {
      const specs = isWin
        ? [
            { label: "Windows (x64)", file: "hogman-windows-amd64.exe", dl: "hogman.exe" },
            { label: "Windows (ARM64)", file: "hogman-windows-arm64.exe", dl: "hogman.exe" },
          ]
        : [
            { label: "Mac (Apple Silicon)", file: "hogman-Darwin-arm64", dl: "hogman" },
            { label: "Mac (Intel)", file: "hogman-Darwin-x86_64", dl: "hogman" },
            { label: "Linux (x64)", file: "hogman-Linux-x86_64", dl: "hogman" },
            { label: "Linux (ARM64)", file: "hogman-Linux-aarch64", dl: "hogman" },
          ];
      specs.forEach((sp) => {
        const a = makeSafeHttpsLink("dl-chip", sp.label, bases.dlBase + "/" + sp.file, sp.dl);
        if (a) els.connectDlGrid.appendChild(a);
      });
      const sums = makeSafeHttpsLink("dl-chip dl-chip-muted", "SHA256SUMS", bases.dlBase + "/SHA256SUMS");
      if (sums) els.connectDlGrid.appendChild(sums);

      const installCmd = isWin
        ? "$s = curl.exe -fsS '" + bases.gateOrigin + "/start.ps1' | Out-String; if ($LASTEXITCODE -eq 0) { & ([scriptblock]::Create($s)) -InstallOnly }"
        : "curl -fsS " + bases.gateOrigin + "/start | sh -s -- --install-only";
      els.connectInstallCmd.textContent = installCmd;
      els.connectInstallCmdBox.hidden = false;
    } else {
      els.connectInstallCmdBox.hidden = true;
    }
  }

  function renderServers(pendingServers, machines) {
    // 1. Pending servers waiting for approval
    els.serversPendingList.replaceChildren();
    if (pendingServers.length > 0) {
      els.serversPendingCount.textContent = pendingServers.length + " pending";
      pendingServers.forEach((item) => {
        els.serversPendingList.appendChild(buildPendingApprovalCard(item));
      });
      els.serversPendingSection.hidden = false;
    } else {
      els.serversPendingSection.hidden = true;
    }

    // 2. Inline connect flow
    syncConnectControls();
    renderConnectOSContent();
    syncConnectPanelExpanded(machines.length);

    // 3. Connected servers
    els.serversList.replaceChildren();
    if (!machines.length) {
      els.serversList.appendChild(
        el(
          "div",
          "empty-state",
          "No servers connected yet. Follow the 2 steps above to connect your first server."
        )
      );
      return;
    }
    machines.forEach((m) => {
      els.serversList.appendChild(buildServerCard(m, { showManageActions: true }));
    });
  }

  // --- Devices View (Pending + Inline Add Device + Personal Devices) ---

  function formatDeviceJoinCommand(shortJoin, joinLink) {
    const cleanShort = String(shortJoin || "").trim();
    if (cleanShort && SAFE_JOIN_ARG_RE.test(cleanShort)) {
      return "hogman join " + cleanShort;
    }
    const cleanLink = String(joinLink || "").trim();
    if (cleanLink && SAFE_DEVICE_JOIN_URL_RE.test(cleanLink)) {
      return "hogman join '" + cleanLink + "'";
    }
    return "";
  }

  async function requestAddDeviceLink() {
    if (!state.activeZone) return;
    const reqZone = state.activeZone;
    const reqSeq = ++state.addDeviceReqSeq;
    state.addDeviceToken = "";
    state.addDeviceLink = "";
    state.addDeviceShort = "";
    state.addDeviceCLI = "";
    els.addDeviceLoading.hidden = false;
    els.addDeviceError.hidden = true;
    els.addDeviceResult.hidden = true;
    if (els.addDeviceLinkBox) els.addDeviceLinkBox.hidden = true;
    els.addDeviceLinkValue.textContent = "";
    els.addDeviceShortValue.textContent = "";
    els.addDeviceShortBox.hidden = true;
    els.addDeviceCliValue.textContent = "";
    els.addDeviceCliBox.hidden = true;
    els.addDeviceExpiry.textContent = "";
    els.addDeviceBtn.disabled = true;

    try {
      const res = await apiPost("/api/pens/" + encodeURIComponent(reqZone) + "/add-device", {});
      if (reqZone !== state.activeZone || reqSeq !== state.addDeviceReqSeq) {
        return;
      }
      const token = String((res && res.token) || "").trim();
      if (token) {
        if (!SAFE_CONNECT_TOKEN_RE.test(token)) {
          throw new Error("A valid join code was not returned.");
        }
        state.addDeviceToken = token;
        state.addDeviceLink = "";
        state.addDeviceShort = String((res && res.short_join) || token).trim();
        state.addDeviceCLI = formatDeviceJoinCommand(token, "");

        if (els.addDeviceLinkBox) els.addDeviceLinkBox.hidden = true;
        els.addDeviceLinkValue.textContent = "";
        if (els.addDeviceShortLabel) {
          els.addDeviceShortLabel.textContent = "One-time join code";
        }
        if (state.addDeviceShort) {
          els.addDeviceShortValue.textContent = state.addDeviceShort;
          els.addDeviceShortBox.hidden = false;
        } else {
          els.addDeviceShortBox.hidden = true;
        }
        if (state.addDeviceCLI) {
          els.addDeviceCliValue.textContent = state.addDeviceCLI;
          els.addDeviceCliBox.hidden = false;
        } else {
          els.addDeviceCliBox.hidden = true;
        }
        els.addDeviceBtn.textContent = "Create a new join code";
      } else {
        const safeLink = safeHttpsURL(res && res.join_link);
        if (!safeLink) {
          throw new Error("A valid join link was not returned.");
        }
        state.addDeviceLink = safeLink;
        state.addDeviceShort = String((res && res.short_join) || "").trim();
        state.addDeviceCLI = formatDeviceJoinCommand(state.addDeviceShort, state.addDeviceLink);

        if (els.addDeviceLinkBox) els.addDeviceLinkBox.hidden = false;
        els.addDeviceLinkValue.textContent = state.addDeviceLink;
        if (els.addDeviceShortLabel) {
          els.addDeviceShortLabel.textContent = "Short join link";
        }
        if (state.addDeviceShort) {
          els.addDeviceShortValue.textContent = state.addDeviceShort;
          els.addDeviceShortBox.hidden = false;
        } else {
          els.addDeviceShortBox.hidden = true;
        }
        if (state.addDeviceCLI) {
          els.addDeviceCliValue.textContent = state.addDeviceCLI;
          els.addDeviceCliBox.hidden = false;
        } else {
          els.addDeviceCliBox.hidden = true;
        }
        els.addDeviceBtn.textContent = "Create a new join link";
      }

      let expSec = Number(res && res.expires_at);
      if ((!Number.isFinite(expSec) || expSec <= 0) && res && res.valid_until) {
        const parsedMs = Date.parse(res.valid_until);
        if (!Number.isNaN(parsedMs)) expSec = Math.floor(parsedMs / 1000);
      }
      if (Number.isFinite(expSec) && expSec > 0) {
        const rel = formatExpiresIn(expSec);
        const ts = formatTimestamp(expSec);
        els.addDeviceExpiry.textContent = ts ? "Works once · " + rel + " (" + ts + ")." : "Works once · " + rel + ".";
      } else {
        els.addDeviceExpiry.textContent = "Works once.";
      }

      const pen = getPenInfo();
      const me = getMeInfo();
      const canApproveHere = canPerformPenLockSigning() || Boolean(pen.penLockEnabled && me.canApproveOwnDevices);
      els.addDevicePenLockNote.textContent = canApproveHere
        ? "Once it connects, approve it from Waiting for your approval above on this device."
        : "Once it connects, approve it from your main device (or ask a pen owner).";
      els.addDevicePenLockNote.hidden = !pen.penLockEnabled;
      els.addDeviceResult.hidden = false;
      schedulePoll();
    } catch (err) {
      if (reqZone !== state.activeZone || reqSeq !== state.addDeviceReqSeq) {
        return;
      }
      els.addDeviceError.textContent = err.message;
      els.addDeviceError.hidden = false;
    } finally {
      if (reqSeq === state.addDeviceReqSeq) {
        els.addDeviceLoading.hidden = true;
        els.addDeviceBtn.disabled = false;
      }
    }
  }

  function renderDevices(pendingDevices) {
    // 1. Pending personal devices waiting for approval
    els.devicesPendingList.replaceChildren();
    if (pendingDevices.length > 0) {
      els.devicesPendingCount.textContent = pendingDevices.length + " pending";
      pendingDevices.forEach((item) => {
        els.devicesPendingList.appendChild(buildPendingApprovalCard(item));
      });
      els.devicesPendingSection.hidden = false;
    } else {
      els.devicesPendingSection.hidden = true;
    }

    // 2. Existing personal devices
    const ov = state.overview || {};
    els.devicesList.replaceChildren();
    const rawDevices = Array.isArray(ov.devices) ? ov.devices : [];
    const personal = rawDevices.filter((d) => String(d.kind || "personal").toLowerCase() !== "server");

    if (!personal.length) {
      els.devicesList.appendChild(
        el("div", "empty-state", "No personal browsing devices listed for this pen yet.")
      );
      return;
    }

    personal.forEach((d) => {
      const id = Number(d.id || d.device_id || 0);
      const name = d.name || d.device_name || d.hostname || "Personal device";
      const online = Boolean(d.online);
      const isCurrent = Boolean(d.is_this_device || d.this_device || d.is_current);
      const owner = d.owner || d.handle || d.member || "";

      const card = el("div", "row-card");
      const main = el("div", "row-main");
      const left = el("div", "row-left");
      const titleLine = el("div", "row-title-line");

      titleLine.appendChild(el("span", "row-title", name));
      titleLine.appendChild(makeBadge(online ? "green" : "muted", online ? "Online" : "Offline", true));
      if (isCurrent) {
        titleLine.appendChild(makeBadge("gold", "This computer", false));
      }
      left.appendChild(titleLine);

      const metaParts = [];
      if (owner) metaParts.push("Owner: " + owner);
      if (d.platform || d.os) metaParts.push(formatPlatform(d.platform || d.os));
      if (!online && d.last_seen) metaParts.push("Last seen " + formatRelativeTime(d.last_seen));
      if (metaParts.length) {
        const meta = el("div", "row-meta");
        meta.appendChild(el("span", "", metaParts.join(" · ")));
        left.appendChild(meta);
      }

      const right = el("div", "row-right");
      if (!isCurrent && id > 0) {
        const rmBtn = el("button", "btn btn-danger btn-sm", "Remove");
        rmBtn.type = "button";
        rmBtn.addEventListener("click", async () => {
          if (!pressTwice("rm-dev:" + id, rmBtn, "Click again to remove")) {
            return;
          }
          rmBtn.disabled = true;
          rmBtn.textContent = "Removing…";
          try {
            await apiPost(penAPI("/remove-device"), { device_id: id });
            showToast("Removed " + name + ".");
            await refreshCurrentPen(true);
          } catch (err) {
            showToast("Could not remove device: " + err.message, { isError: true });
            rmBtn.disabled = false;
            rmBtn.textContent = "Remove";
          }
        });
        right.appendChild(rmBtn);
      }

      main.appendChild(left);
      main.appendChild(right);
      card.appendChild(main);
      els.devicesList.appendChild(card);
    });
  }

  // --- Members View (Owner/Admin only: Inline Invite + People List) ---

  function formatInviteCommand(token) {
    const clean = String(token || "").trim();
    if (!clean || !SAFE_JOIN_ARG_RE.test(clean)) return "";
    return "hogman join " + clean;
  }

  function renderMembers() {
    const ov = state.overview || {};
    const me = getMeInfo();
    const canSign = canPerformPenLockSigning();
    els.navMembers.hidden = !me.isAdmin;
    els.inviteNonSignerNote.hidden = !me.isAdmin || canSign;
    els.inviteHandle.disabled = !canSign;
    els.inviteRole.disabled = !canSign;
    els.inviteSubmitBtn.disabled = !canSign || state.inviteInFlight;
    els.inviteSubmitBtn.title = canSign
      ? ""
      : "Use your main device with Pen Lock signing enabled to invite members.";

    els.membersList.replaceChildren();
    if (!me.isAdmin) return;

    const members = Array.isArray(ov.members) ? ov.members : [];
    if (!members.length) {
      els.membersList.appendChild(
        el("div", "empty-state", "No other members yet. Use the form above to invite someone to this pen.")
      );
      return;
    }

    members.forEach((m) => {
      const handle = m.handle || "";
      const role = String(m.role || "member").toLowerCase();
      const isSelf = Boolean(m.is_self || (me.handle && handle.toLowerCase() === me.handle.toLowerCase()));
      const devCount = typeof m.devices === "number" ? m.devices : Number(m.device_count || 0);

      const card = el("div", "row-card");
      const main = el("div", "row-main");
      const left = el("div", "row-left");
      const titleLine = el("div", "row-title-line");

      titleLine.appendChild(el("span", "row-title", handle || "Member"));
      if (role === "owner") {
        titleLine.appendChild(makeBadge("gold", "Owner", false));
      } else if (role === "admin") {
        titleLine.appendChild(makeBadge("amber", "Admin", false));
      } else {
        titleLine.appendChild(makeBadge("muted", "Member", false));
      }
      if (isSelf) {
        titleLine.appendChild(makeBadge("green", "You", false));
      }
      if (m.status && m.status !== "active") {
        titleLine.appendChild(makeBadge("amber", m.status, false));
      }
      left.appendChild(titleLine);

      const meta = el("div", "row-meta");
      meta.appendChild(el("span", "", devCount + (devCount === 1 ? " device" : " devices")));
      left.appendChild(meta);

      const memberSubPens = Array.isArray(m.subpens)
        ? m.subpens.map((s) => String(s || "").trim().toLowerCase()).filter(Boolean)
        : [];
      if (memberSubPens.length > 0) {
        const spRow = el("div", "member-subpens-row");
        memberSubPens.forEach((slug) => {
          const pill = el("button", "member-subpen-pill", "↳ " + slug);
          pill.type = "button";
          pill.title = "Open sub-pen " + slug;
          pill.addEventListener("click", () => {
            if (findSubPen(slug)) openSubPenView(slug);
          });
          spRow.appendChild(pill);
        });
        left.appendChild(spRow);
      }

      const right = el("div", "row-right");
      const canKick = canSign && !isSelf && (me.isOwner || role === "member") && role !== "owner";
      if (canKick && handle) {
        const kickBtn = el("button", "btn btn-danger btn-sm", "Kick");
        kickBtn.type = "button";
        if (memberSubPens.length > 0) {
          kickBtn.title =
            "Removes " + handle + " from this pen and its sub-pens (" + memberSubPens.join(", ") + ").";
        }
        kickBtn.addEventListener("click", async () => {
          const armedCopy =
            memberSubPens.length > 0 ? "Kick from pen & sub-pens?" : "Click again to kick";
          if (!pressTwice("kick:" + handle, kickBtn, armedCopy)) {
            return;
          }
          kickBtn.disabled = true;
          kickBtn.textContent = "Removing…";
          try {
            await apiPost(penAPI("/kick"), { handle: handle, reason: "removed from dashboard" });
            showToast(
              memberSubPens.length > 0
                ? "Removed " + handle + " from this pen and its sub-pens."
                : "Removed " + handle + " from this pen."
            );
            await refreshCurrentPen(true);
          } catch (err) {
            showToast("Could not kick " + handle + ": " + err.message, { isError: true });
            kickBtn.disabled = false;
            kickBtn.textContent = "Kick";
          }
        });
        right.appendChild(kickBtn);
      }

      main.appendChild(left);
      main.appendChild(right);
      card.appendChild(main);
      els.membersList.appendChild(card);
    });
  }

  // --- Billing Banner & Renewal ---

  function createRenewButton(errEl, btnClass) {
    const btn = el("button", btnClass || "btn btn-primary btn-sm", "Renew now");
    btn.type = "button";
    btn.addEventListener("click", async () => {
      btn.disabled = true;
      btn.textContent = "Opening…";
      if (errEl) errEl.hidden = true;
      try {
        const r = await apiPost(penAPI("/billing/renew"), {});
        const safeUrl = safeHttpsURL(r && r.url);
        if (safeUrl) {
          window.location.assign(safeUrl);
          return;
        }
        throw new Error("Renewal link was not returned.");
      } catch (err) {
        if (errEl) {
          errEl.textContent = err.message;
          errEl.hidden = false;
        } else {
          showToast("Could not start renewal: " + err.message, { isError: true });
        }
        btn.disabled = false;
        btn.textContent = "Renew now";
      }
    });
    return btn;
  }

  function renderBillingBanner() {
    const me = getMeInfo();
    const st = me.billing;
    els.billingBanner.replaceChildren();
    if (!st || (st.state !== "grace" && st.state !== "renew_only")) {
      els.billingBanner.hidden = true;
      return;
    }

    const body = el("div", "billing-banner-body");
    const p = document.createElement("p");
    const strong = document.createElement("strong");
    const errEl = el("div", "callout-inline-err");
    errEl.setAttribute("role", "alert");
    errEl.hidden = true;

    if (st.state === "renew_only") {
      strong.textContent = "Woken for renewal: ";
      p.appendChild(strong);
      let until = "shortly";
      if (st.wake_until) {
        const d = new Date(st.wake_until);
        if (!Number.isNaN(d.getTime())) {
          const mins = Math.max(0, Math.ceil((d.getTime() - Date.now()) / 60000));
          until = formatUTCTime(d) + " UTC (" + mins + " min left)";
        }
      }
      p.appendChild(
        document.createTextNode(
          "this pen is temporarily awake for billing renewal until " +
            until +
            ". Shares, invites, devices, and access for other members are unavailable until the pen is renewed. Once payment completes, normal access restores automatically."
        )
      );
    } else {
      strong.textContent = "Renewal needed: ";
      p.appendChild(strong);
      let until = "soon";
      if (st.grace_until) {
        const d = new Date(st.grace_until);
        if (!Number.isNaN(d.getTime())) {
          const days = Math.max(0, Math.ceil((d.getTime() - Date.now()) / 86400000));
          until = formatUTCDate(d) + " (" + days + " day" + (days === 1 ? "" : "s") + " left)";
        }
      }
      if (me.isAdmin) {
        p.appendChild(
          document.createTextNode(
            "this pen is in its 30-day grace period and will go to sleep on " +
              until +
              ". Any owner or admin can renew from here for a fresh year (an admin who pays becomes an owner)."
          )
        );
      } else {
        p.appendChild(
          document.createTextNode(
            "this pen is in its 30-day grace period and will go to sleep on " +
              until +
              ". Ask an owner or admin to renew it."
          )
        );
      }
    }

    body.appendChild(p);
    body.appendChild(errEl);
    els.billingBanner.appendChild(body);

    if (st.can_renew) {
      const actions = el("div", "panel-actions");
      actions.appendChild(createRenewButton(errEl, "btn btn-primary btn-sm"));
      els.billingBanner.appendChild(actions);
    }

    els.billingBanner.hidden = false;
  }

  // --- Activity View (Admin-only, Lazy) ---

  async function loadActivity(force) {
    const me = getMeInfo();
    if (!me.isAdmin || !state.activeZone) return;
    const reqZone = state.activeZone;
    const reqSeq = ++state.auditReqSeq;
    els.activityError.hidden = true;
    els.activityRefreshBtn.disabled = true;
    if (state.auditLoadedZone !== reqZone) {
      els.activityList.replaceChildren(el("div", "empty-state", "Loading activity…"));
      els.activityMoreRow.hidden = true;
      els.activityCount.textContent = "";
    }
    try {
      const res = await apiGet("/api/pens/" + encodeURIComponent(reqZone) + "/audit");
      if (reqZone !== state.activeZone || reqSeq !== state.auditReqSeq) {
        return;
      }
      state.auditEntries = Array.isArray(res && res.entries) ? res.entries : [];
      state.auditLoadedZone = reqZone;
      if (!force) {
        state.auditShown = 25;
      }
      renderActivity();
    } catch (err) {
      if (reqZone !== state.activeZone || reqSeq !== state.auditReqSeq) {
        return;
      }
      els.activityError.textContent = err.message;
      els.activityError.hidden = false;
      if (state.auditLoadedZone !== reqZone) {
        els.activityList.replaceChildren();
      }
    } finally {
      if (reqSeq === state.auditReqSeq) {
        els.activityRefreshBtn.disabled = false;
      }
    }
  }

  function renderActivity() {
    els.activityList.replaceChildren();
    const all = Array.isArray(state.auditEntries) ? state.auditEntries : [];
    const slice = all.slice(0, state.auditShown);
    els.activityCount.textContent = all.length
      ? slice.length + (slice.length < all.length ? " of " + all.length : "") + (all.length === 1 ? " event" : " events")
      : "";
    els.activityMoreRow.hidden = slice.length >= all.length;

    if (!all.length) {
      els.activityList.appendChild(el("div", "empty-state", "No activity recorded for this pen yet."));
      return;
    }

    slice.forEach((a) => {
      const card = el("div", "row-card");
      const main = el("div", "row-main");
      const left = el("div", "row-left");
      const titleLine = el("div", "row-title-line");

      const rawAct = a.action || "event";
      const label = AUDIT_ACTION_LABELS[rawAct] || rawAct;
      const isWarn =
        rawAct.includes("kick") ||
        rawAct.includes("suspend") ||
        rawAct.includes("revoke") ||
        rawAct.includes("reject") ||
        rawAct.includes("delete") ||
        rawAct.includes("member_remove") ||
        rawAct.includes("auto_close") ||
        rawAct.includes("brute_force");
      titleLine.appendChild(makeBadge(isWarn ? "amber" : "muted", label, false));
      const actorText = a.actor || "system";
      const summary = a.target ? actorText + " → " + a.target : actorText;
      titleLine.appendChild(el("span", "row-title", summary));
      left.appendChild(titleLine);

      if (a.detail) {
        const meta = el("div", "row-meta");
        meta.appendChild(el("span", "", formatAuditDetail(a.detail)));
        left.appendChild(meta);
      }

      const right = el("div", "row-right");
      if (a.at) {
        right.appendChild(el("span", "audit-time", formatTimestamp(a.at)));
      }

      main.appendChild(left);
      main.appendChild(right);
      card.appendChild(main);
      els.activityList.appendChild(card);
    });
  }

  // --- Settings View ---

  function syncPenDeleteMatch() {
    const target = state.penDeleteTarget;
    if (!target) {
      els.penDeleteSubmitBtn.disabled = true;
      return;
    }
    const val = els.penDeleteInput.value.trim();
    const len = [...val].length;
    els.penDeleteSubmitBtn.disabled = len > 63 || val.toLowerCase() !== target.toLowerCase();
  }

  function resetPenDeleteForm() {
    els.penDeleteForm.hidden = true;
    els.penDeleteOpenRow.hidden = false;
    els.penDeleteError.hidden = true;
    els.penDeleteInput.value = "";
    els.penDeleteSubmitBtn.textContent = "Continue to delete";
    els.penDeleteSubmitBtn.disabled = true;
  }

  function renderPenDelete(me) {
    const pd = me.penDelete;
    if (!me.isOwner || !pd || !pd.can_delete || !pd.pen) {
      state.penDeleteTarget = "";
      els.penDeleteSection.hidden = true;
      resetPenDeleteForm();
      return;
    }

    const penName = String(pd.pen);
    const penChanged = state.penDeleteTarget !== penName;
    state.penDeleteTarget = penName;

    els.penDeleteLead.textContent = "Permanently delete " + penName + " and remove all access immediately.";
    els.penDeleteLabel.textContent = "Type " + penName + " to confirm";
    els.penDeleteInput.placeholder = penName;

    els.penDeleteBullets.replaceChildren();
    const addBullet = (text) => {
      els.penDeleteBullets.appendChild(el("li", "", text));
    };
    const mCount = typeof pd.member_count === "number" ? pd.member_count : 0;
    const dCount = typeof pd.device_count === "number" ? pd.device_count : 0;
    addBullet(
      "Everyone in this pen (" +
        mCount +
        " member" +
        (mCount === 1 ? "" : "s") +
        ", " +
        dCount +
        " device" +
        (dCount === 1 ? "" : "s") +
        ") loses access right away."
    );
    if (Array.isArray(pd.other_owners) && pd.other_owners.length > 0) {
      const n = pd.other_owners.length;
      addBullet(
        "This also removes it for " +
          n +
          " other owner" +
          (n === 1 ? "" : "s") +
          " (" +
          pd.other_owners.join(", ") +
          ")."
      );
    }
    addBullet(
      "Any active yearly subscription is cancelled immediately (remaining paid time is forfeited — no refund)."
    );
    addBullet("The name " + penName + " is permanently retired and cannot be reused.");
    addBullet("Encrypted backups are kept for 30 days and then deleted.");

    if (penChanged) {
      resetPenDeleteForm();
    } else {
      syncPenDeleteMatch();
    }
    els.penDeleteSection.hidden = false;
  }

  function renderSettings() {
    const pen = getPenInfo();
    const me = getMeInfo();
    const enabled = pen.penLockEnabled;

    els.settingsAccountSlot.replaceChildren();
    if (pen.zone && SAFE_ORIGIN_HOST_RE.test(pen.zone)) {
      const dirLink = makeSafeHttpsLink(
        "btn btn-secondary btn-sm",
        "Open shared directory ↗",
        "https://home." + pen.zone + "/"
      );
      if (dirLink) els.settingsAccountSlot.appendChild(dirLink);
    }

    els.settingsBody.replaceChildren();

    // 1. Plan & billing card
    const b = me.billing;
    const planRaw = b && b.plan ? String(b.plan).toLowerCase() : "";
    const planLabel =
      planRaw === "work"
        ? "Work"
        : planRaw === "personal"
          ? "Personal"
          : planRaw === "free"
            ? "Free"
            : b && b.plan
              ? String(b.plan)
              : "";
    let statusText = planLabel || "Active";
    let statusWarn = false;
    if (b && b.state === "grace") {
      const graceDate = formatUTCDate(b.grace_until);
      statusText =
        (planLabel ? planLabel + " · " : "") +
        "Grace period" +
        (graceDate ? " (sleeps " + graceDate + ")" : "");
      statusWarn = true;
    } else if (b && b.state === "renew_only") {
      statusText = (planLabel ? planLabel + " · " : "") + "Temporary wake for renewal";
      statusWarn = true;
    } else if (b && b.state === "active") {
      const paidDate = formatUTCDate(b.paid_until);
      statusText = paidDate ? (planLabel || "Active") + " · Paid until " + paidDate : planLabel || "Active";
    }

    const planCard = el("div", "setting-card");
    planCard.appendChild(el("div", "setting-label", "Plan & billing"));
    planCard.appendChild(el("div", statusWarn ? "setting-value warn-text" : "setting-value", statusText));
    if (me.isAdmin && me.owners > 0) {
      if (me.owners === 1) {
        planCard.appendChild(el("div", "muted warn-text", "1 owner — consider appointing a backup owner"));
      } else {
        planCard.appendChild(el("div", "muted", me.owners + " owners"));
      }
    }
    if (b && b.can_renew && (b.state === "grace" || b.state === "renew_only")) {
      const renewActions = el("div", "setting-actions");
      const renewErr = el("div", "callout-inline-err");
      renewErr.setAttribute("role", "alert");
      renewErr.hidden = true;
      renewActions.appendChild(createRenewButton(renewErr, "btn btn-primary btn-sm"));
      renewActions.appendChild(renewErr);
      planCard.appendChild(renewActions);
    }
    els.settingsBody.appendChild(planCard);

    // 2. Pen Lock protection card
    const statusCard = el("div", "setting-card");
    statusCard.appendChild(el("div", "setting-label", "Pen Lock protection"));
    statusCard.appendChild(el("div", "setting-value", enabled ? "Protected" : "Not enabled"));
    statusCard.appendChild(
      el(
        "div",
        "muted",
        enabled
          ? "Every new server, device, shared site, and member must be approved by a trusted owner device."
          : "Pen Lock is not active on this pen yet."
      )
    );
    els.settingsBody.appendChild(statusCard);

    // 3. Trusted owner devices card
    const keysCount = pen.activeKeysCount;
    const keysCard = el("div", "setting-card");
    keysCard.appendChild(el("div", "setting-label", "Trusted owner devices"));
    keysCard.appendChild(
      el(
        "div",
        "setting-value",
        keysCount > 0
          ? keysCount + (keysCount === 1 ? " trusted key" : " trusted keys")
          : "Active on this computer"
      )
    );
    keysCard.appendChild(
      el("div", "muted", "Your signing key stays privately on your device and is never stored on Hogman servers.")
    );
    els.settingsBody.appendChild(keysCard);

    // 4. Connection health card
    const syncCard = el("div", "setting-card");
    syncCard.appendChild(el("div", "setting-label", "Connection health"));
    const isSyncStale = pen.warnings.some((w) => /not synced|stale/i.test(String(w || "")));
    syncCard.appendChild(
      el("div", isSyncStale ? "setting-value warn-text" : "setting-value", isSyncStale ? "Sync delayed" : "Connected")
    );
    const lastChecked = pen.lastSynced ? formatRelativeTime(pen.lastSynced) : "";
    if (lastChecked) {
      syncCard.appendChild(el("div", "muted", "Last checked: " + lastChecked));
    }
    syncCard.appendChild(el("div", "muted", "Pen address: " + (pen.zone || "—")));
    els.settingsBody.appendChild(syncCard);

    // 5. Notices card
    if (pen.warnings.length) {
      const warnCard = el("div", "setting-card");
      warnCard.appendChild(el("div", "setting-label", "Notices"));
      pen.warnings.forEach((w) => {
        warnCard.appendChild(el("div", "muted", w));
      });
      els.settingsBody.appendChild(warnCard);
    }

    // 6. Delete pen danger panel (owner-only when hosted deletion is enabled)
    renderPenDelete(me);
  }

  // --- My Servers View (Cross-Pen Unified List) ---

  function updateMyServersBadge() {
    if (!els.badgeMyServers) return;
    const count = state.myServers.length;
    if (count > 0) {
      els.badgeMyServers.textContent = String(count);
      els.badgeMyServers.setAttribute("aria-label", count + (count === 1 ? " managed server" : " managed servers"));
      els.badgeMyServers.hidden = false;
    } else {
      els.badgeMyServers.textContent = "";
      els.badgeMyServers.removeAttribute("aria-label");
      els.badgeMyServers.hidden = true;
    }
  }

  function renderMyServers() {
    if (!els.myServersList) return;
    if (els.myServersError) {
      els.myServersError.textContent = state.myServersError || "";
      els.myServersError.hidden = !state.myServersError;
    }
    els.myServersList.replaceChildren();
    if (!state.myServersLoaded && !state.myServers.length) {
      els.myServersList.appendChild(el("div", "empty-state", "Loading your servers…"));
      return;
    }
    if (!state.myServers.length) {
      const empty = el("div", "empty-state");
      empty.appendChild(
        el(
          "span",
          "",
          "No managed servers found across your connected pens yet. Connect a computer in any pen to manage its shares here."
        )
      );
      const goBtn = el("button", "btn btn-primary", "Connect a server →");
      goBtn.type = "button";
      goBtn.addEventListener("click", () => setActiveView("servers"));
      empty.appendChild(goBtn);
      els.myServersList.appendChild(empty);
      return;
    }

    state.myServers.forEach((srv) => {
      const card = el("div", "row-card row-card-clickable");
      const openSrv = () => {
        openMachineDetail({
          primaryZone: srv.primary_zone,
          consoleFQDN: srv.console_fqdn,
          shortName: srv.short_name || shortNameFromFQDN(srv.console_fqdn, srv.primary_zone),
          displayName: srv.label || srv.hostname || "Server",
          hostname: srv.hostname || "",
          nodePubKeyHex: srv.node_pubkey_hex || "",
          online: Boolean(srv.online),
          canManage: srv.can_manage !== false,
          defaultTargetZone: srv.primary_zone,
          pens: Array.isArray(srv.pens) ? srv.pens : [],
        });
      };
      card.addEventListener("click", (e) => {
        if (e.target.closest("button, a, input, form, label, select")) return;
        openSrv();
      });

      const main = el("div", "row-main");
      const left = el("div", "row-left");
      const titleLine = el("div", "row-title-line");

      const displayLabel = srv.label || srv.hostname || "Server";
      titleLine.appendChild(el("span", "row-title", displayLabel));
      titleLine.appendChild(makeBadge(srv.online ? "green" : "muted", srv.online ? "Online" : "Offline", true));

      const pens = Array.isArray(srv.pens) ? srv.pens : [];
      pens.forEach((p) => {
        const pLabel = p.short_name || shortPenLabel(p.zone);
        if (!pLabel) return;
        const kind = p.primary ? "gold" : (p.verified_in_pen ? "green" : "muted");
        const pill = makeBadge(kind, pLabel, false);
        if (!p.verified_in_pen) {
          pill.title = "Not joined or verified in this dashboard";
        }
        titleLine.appendChild(pill);
      });
      left.appendChild(titleLine);

      const metaParts = [];
      if (srv.hostname && srv.hostname !== displayLabel) metaParts.push(srv.hostname);
      if (srv.platform) metaParts.push(formatPlatform(srv.platform));
      const total = Number(srv.total_shares || 0);
      metaParts.push(total === 0 ? "No active shares" : total + (total === 1 ? " active share" : " active shares"));
      if (pens.length > 1) {
        const perPen = pens
          .filter((p) => Number(p.share_count || 0) > 0)
          .map((p) => (p.short_name || shortPenLabel(p.zone)) + ": " + p.share_count);
        if (perPen.length) metaParts.push(perPen.join(", "));
      }
      if (metaParts.length) {
        const meta = el("div", "row-meta");
        meta.appendChild(el("span", "", metaParts.join(" · ")));
        left.appendChild(meta);
      }

      const right = el("div", "row-right");
      const manageBtn = el("button", "btn btn-primary btn-sm", "Manage shares →");
      manageBtn.type = "button";
      manageBtn.addEventListener("click", openSrv);
      right.appendChild(manageBtn);

      main.appendChild(left);
      main.appendChild(right);
      card.appendChild(main);
      els.myServersList.appendChild(card);
    });
  }

  async function loadMyServers(soft) {
    if (!state.bearerToken) return;
    const reqSeq = ++state.myServersReqSeq;
    try {
      const data = await apiGet("/api/servers");
      if (reqSeq !== state.myServersReqSeq) return;
      const list = Array.isArray(data && data.servers) ? data.servers : [];
      const byId = new Map();
      list.forEach((srv) => {
        if (!srv || !srv.console_fqdn || !srv.primary_zone) return;
        const id = srv.id || (srv.primary_zone + "|" + srv.console_fqdn);
        byId.set(id, srv);
        byId.set(String(srv.primary_zone).toLowerCase() + "|" + String(srv.console_fqdn).toLowerCase(), srv);
      });
      const links = Object.create(null);
      const rawLinks = data && data.shares_only_links && typeof data.shares_only_links === "object"
        ? data.shares_only_links
        : {};
      Object.keys(rawLinks).forEach((k) => {
        const parts = String(k).toLowerCase().split("|");
        if (parts.length !== 2 || !parts[0] || !PUBKEY_HEX64_RE.test(parts[1])) return;
        const val = String(rawLinks[k] || "").trim();
        if (val && byId.has(val)) {
          links[parts[0] + "|" + parts[1]] = val;
        }
      });
      state.myServers = list;
      state.myServersById = byId;
      state.sharesOnlyLinks = links;
      state.myServersLoaded = true;
      state.myServersError = "";
      updateMyServersBadge();
      renderMyServers();

      // Re-render current pen's Home and Servers lists so newly correlated
      // cross-pen server cards immediately upgrade to clickable.
      if (
        state.overview &&
        !state.activeMachine &&
        state.editingInlineKey === "" &&
        state.armedButtons.size === 0 &&
        state.confirmingRejectKeys.size === 0
      ) {
        const pen = getPenInfo();
        const ov = state.overview;
        const pendingRaw = Array.isArray(ov.pending_approvals) ? ov.pending_approvals : [];
        const pendingServers = pendingRaw.map(normalizePendingApproval).filter((item) => item.isServer);
        const machines = (Array.isArray(ov.machines) ? ov.machines : []).map((m) => normalizeMachine(m, pen.zone));
        const sites = (Array.isArray(ov.sites) ? ov.sites : []).map((s) => normalizeSite(s, pen.zone));
        const subpens = getSubPens();
        const portShares = getNormalizedPortShares();
        renderHome(machines, sites, subpens, portShares);
        renderServers(pendingServers, machines);
        if (state.activeView === "subpen" && !state.subpenEditOpen && !state.subpenDeleteOpen && !state.subpenPendingForceRemove && !state.subpenMemberSearch) {
          renderSubPenView();
        }
      }
    } catch (err) {
      if (reqSeq !== state.myServersReqSeq) return;
      state.myServersLoaded = true;
      if (err.status === 401) return;
      if (!soft || state.activeView === "my-servers") {
        state.myServersError = err.message || "Could not load your servers.";
      }
      renderMyServers();
    }
  }

  // --- Server Detail View ---

  function getActiveMachinePens() {
    const m = state.activeMachine;
    const ov = state.machineOverview;
    if (ov && Array.isArray(ov.pens) && ov.pens.length > 0) {
      return ov.pens;
    }
    if (m && Array.isArray(m.pens) && m.pens.length > 0) {
      return m.pens;
    }
    if (m && m.primaryZone) {
      return [
        {
          zone: m.primaryZone,
          short_name: shortPenLabel(m.primaryZone),
          primary: true,
          node_pubkey_hex: m.nodePubKeyHex || "",
          verified_in_pen: true,
          can_share: true,
        },
      ];
    }
    return [];
  }

  function deriveSubPenSummariesForZone(zone, rawPenSubPens) {
    if (Array.isArray(rawPenSubPens)) {
      const seen = new Set();
      const out = [];
      rawPenSubPens.forEach((sp) => {
        if (!sp || !sp.slug || sp.can_share === false) return;
        const slug = String(sp.slug).trim().toLowerCase();
        if (validateSubPenSlugClient(slug) || seen.has(slug)) return;
        seen.add(slug);
        out.push({
          slug: slug,
          display_name: String(sp.display_name || "").trim(),
        });
      });
      return out;
    }
    const activeZ = String(state.activeZone || "").trim().toLowerCase().replace(/\.$/, "");
    if (zone && zone === activeZ && state.overview && Array.isArray(state.overview.subpens)) {
      return getSubPens()
        .filter((sp) => canShareIntoSubPen(sp))
        .map((sp) => ({
          slug: sp.slug,
          display_name: sp.rawDisplayName || sp.displayName,
        }));
    }
    return [];
  }

  function getShareablePensForActiveMachine() {
    const m = state.activeMachine;
    const primaryZone = String((m && m.primaryZone) || state.activeZone || "").trim().toLowerCase();
    const rawPens = getActiveMachinePens();
    const shareable = [];
    const seen = new Set();
    rawPens.forEach((p) => {
      const z = String((p && p.zone) || "").trim().toLowerCase().replace(/\.$/, "");
      if (!z || z.includes("|") || seen.has(z)) return;
      const verified = p.verified_in_pen === undefined ? z === primaryZone : Boolean(p.verified_in_pen);
      const canShare = p.can_share === undefined ? verified : Boolean(p.can_share);
      if (!verified || !canShare) return;
      seen.add(z);
      shareable.push({
        zone: z,
        short_name: p.short_name || shortPenLabel(z),
        primary: Boolean(p.primary || z === primaryZone),
        node_pubkey_hex: String(p.node_pubkey_hex || "").trim().toLowerCase(),
        subpens: deriveSubPenSummariesForZone(z, p.subpens),
      });
    });
    if (!shareable.length && primaryZone && !primaryZone.includes("|")) {
      shareable.push({
        zone: primaryZone,
        short_name: shortPenLabel(primaryZone),
        primary: true,
        node_pubkey_hex: String((m && m.nodePubKeyHex) || "").trim().toLowerCase(),
        subpens: deriveSubPenSummariesForZone(primaryZone, undefined),
      });
    }
    return shareable;
  }

  function populateSharePenSelect(selectEl, fieldWrapEl, labelEl, opts) {
    if (!selectEl) return;
    const m = state.activeMachine;
    const primaryOnly = Boolean(opts && opts.primaryOnly);
    const primaryZone = String((m && m.primaryZone) || state.activeZone || "").trim().toLowerCase();
    const allPens = getShareablePensForActiveMachine();
    const primaryPens = primaryOnly ? allPens.filter((p) => p.zone === primaryZone || p.primary) : allPens;
    const pens = primaryPens.length > 0 ? primaryPens : allPens;
    const preferredZone = String((m && (m.defaultTargetZone || m.primaryZone)) || state.activeZone || "")
      .trim()
      .toLowerCase();
    const preferredSubPen = String((m && m.defaultTargetSubPen) || "").trim().toLowerCase();

    let totalScopes = 0;
    let hasAnySubPens = false;
    const validScopes = new Set();
    const allOptions = [];

    selectEl.replaceChildren();
    pens.forEach((p) => {
      const spList = Array.isArray(p.subpens) ? p.subpens : [];
      totalScopes += 1 + spList.length;
      if (spList.length > 0) hasAnySubPens = true;
    });

    if (hasAnySubPens) {
      pens.forEach((p) => {
        const groupLabel = p.primary && pens.length > 1
          ? (p.short_name || p.zone) + " (primary)"
          : (p.short_name || p.zone);
        const og = document.createElement("optgroup");
        og.label = groupLabel;

        const parentOpt = document.createElement("option");
        parentOpt.value = p.zone;
        parentOpt.textContent = "Everyone in " + (p.short_name || p.zone);
        og.appendChild(parentOpt);
        validScopes.add(parentOpt.value);
        allOptions.push(parentOpt);

        (p.subpens || []).forEach((sp) => {
          const spOpt = document.createElement("option");
          spOpt.value = p.zone + "|" + sp.slug;
          const labelSuffix = sp.display_name && sp.display_name !== sp.slug ? " (" + sp.display_name + ")" : "";
          spOpt.textContent = "↳ " + (p.short_name || p.zone) + " / " + sp.slug + labelSuffix;
          og.appendChild(spOpt);
          validScopes.add(spOpt.value);
          allOptions.push(spOpt);
        });
        selectEl.appendChild(og);
      });
    } else {
      pens.forEach((p) => {
        const opt = document.createElement("option");
        opt.value = p.zone;
        opt.textContent = p.primary && pens.length > 1
          ? (p.short_name || p.zone) + " (primary)"
          : (p.short_name || p.zone);
        selectEl.appendChild(opt);
        validScopes.add(opt.value);
        allOptions.push(opt);
      });
    }

    const preferredScope = preferredZone && preferredSubPen ? preferredZone + "|" + preferredSubPen : preferredZone;
    let chosenScope = "";
    if (preferredScope && validScopes.has(preferredScope)) {
      chosenScope = preferredScope;
    } else if (preferredZone && validScopes.has(preferredZone)) {
      chosenScope = preferredZone;
    } else if (primaryZone && validScopes.has(primaryZone)) {
      chosenScope = primaryZone;
    } else if (allOptions.length > 0) {
      chosenScope = allOptions[0].value;
    }

    allOptions.forEach((opt) => {
      opt.selected = opt.value === chosenScope;
    });
    selectEl.value = chosenScope;

    if (labelEl) {
      labelEl.textContent = hasAnySubPens ? "Share into" : "Share into pen";
    }
    if (fieldWrapEl) {
      fieldWrapEl.hidden = totalScopes <= 1;
    }
  }

  function getSelectedSharePen(selectEl) {
    const pens = getShareablePensForActiveMachine();
    const rawVal = String((selectEl && selectEl.value) || "").trim().toLowerCase();
    const sepIdx = rawVal.indexOf("|");
    const hasExtraSep = sepIdx >= 0 && rawVal.indexOf("|", sepIdx + 1) >= 0;
    const zoneVal = sepIdx >= 0 ? rawVal.slice(0, sepIdx) : rawVal;
    const rawSubPenVal = sepIdx >= 0 && !hasExtraSep ? rawVal.slice(sepIdx + 1) : "";
    const subpenVal = rawSubPenVal && !validateSubPenSlugClient(rawSubPenVal) ? rawSubPenVal : "";

    const match = pens.find((p) => p.zone === zoneVal) || (pens.length > 0 ? pens[0] : null);
    if (match) {
      const matchedSubPen = subpenVal
        ? (match.subpens || []).find((sp) => sp.slug === subpenVal) || null
        : null;
      return {
        zone: match.zone,
        subpen: matchedSubPen ? matchedSubPen.slug : "",
        subpen_display_name: matchedSubPen ? matchedSubPen.display_name : "",
        short_name: match.short_name,
        primary: match.primary,
        node_pubkey_hex: match.node_pubkey_hex,
      };
    }
    const m = state.activeMachine;
    const fallbackZone = String((m && m.primaryZone) || state.activeZone || "").trim().toLowerCase();
    return {
      zone: fallbackZone,
      subpen: "",
      subpen_display_name: "",
      short_name: shortPenLabel(fallbackZone),
      primary: true,
      node_pubkey_hex: String((m && m.nodePubKeyHex) || "").trim().toLowerCase(),
    };
  }

  function renderMachineDetailPens(pens) {
    if (!els.machineDetailPens) return;
    els.machineDetailPens.replaceChildren();
    const list = Array.isArray(pens) ? pens : [];
    if (!list.length) {
      els.machineDetailPens.hidden = true;
      return;
    }
    list.forEach((p) => {
      const label = p.short_name || shortPenLabel(p.zone);
      if (!label) return;
      const verified = p.verified_in_pen !== false;
      const kind = p.primary ? "gold" : (verified ? "green" : "muted");
      const badge = makeBadge(kind, p.primary ? label + " · primary" : label, false);
      if (!verified) {
        badge.title = "Not joined or verified on this computer";
      }
      els.machineDetailPens.appendChild(badge);
    });
    els.machineDetailPens.hidden = els.machineDetailPens.children.length === 0;
  }

  async function openMachineDetail(machine) {
    if (!machine || machine.sharesOnly || !machine.consoleFQDN) return;
    const primaryZone = String(machine.primaryZone || state.activeZone || "").trim().toLowerCase();
    const defaultTargetZone = String(machine.defaultTargetZone || state.activeZone || primaryZone || "").trim().toLowerCase();
    const defaultTargetSubPen = String(machine.defaultTargetSubPen || "").trim().toLowerCase();
    state.machineReturnView = state.activeView || "home";
    state.machineReturnSubPen = state.activeView === "subpen" ? state.activeSubPenSlug : "";
    state.activeMachine = Object.assign({}, machine, {
      primaryZone: primaryZone,
      defaultTargetZone: defaultTargetZone,
      defaultTargetSubPen: defaultTargetSubPen,
      shortName: machine.shortName || shortNameFromFQDN(machine.consoleFQDN, primaryZone),
    });
    state.machineOverview = null;
    state.machineAppsFilter = "known";
    state.editingInlineKey = "";
    state.confirmingRejectKeys.clear();
    clearArmedButtons();
    stopPolling();

    if (state.machineReturnView === "subpen" && state.machineReturnSubPen) {
      const penLabel = shortPenLabel(state.activeZone || defaultTargetZone);
      els.machineBackBtn.textContent = "← Back to " + (penLabel ? penLabel + " / " : "") + state.machineReturnSubPen;
    } else if (state.machineReturnView === "my-servers") {
      els.machineBackBtn.textContent = "← Back to My Servers";
    } else if (state.machineReturnView === "servers") {
      els.machineBackBtn.textContent = "← Back to Servers";
    } else {
      els.machineBackBtn.textContent = "← Back to Overview";
    }
    els.machineDetailName.textContent = machine.displayName || machine.hostname || "Server";
    els.machineDetailStatus.replaceChildren(
      makeBadge(machine.online ? "green" : "muted", machine.online ? "Online" : "Offline", true)
    );
    els.machineDetailMeta.textContent = machine.hostname || "";
    renderMachineDetailPens(state.activeMachine.pens || []);
    els.machineRenameForm.hidden = true;
    els.machineRenameBtn.hidden = !state.activeMachine.shortName || !state.activeMachine.canManage;
    els.machineDetailError.hidden = true;
    syncMachineAppsFilterPills(0, 0);
    els.machineSharesList.replaceChildren(el("div", "empty-state", "Loading shared folders and apps…"));
    els.machineAppsList.replaceChildren(el("div", "empty-state", "Checking running apps…"));

    els.penLoading.hidden = true;
    els.penWorkspace.hidden = true;
    els.penUnavailable.hidden = true;
    els.machineDetailView.hidden = false;

    await loadMachineOverview();
  }

  function closeMachineDetail() {
    const returnView = state.machineReturnView || state.activeView || "home";
    const returnSubPen = state.machineReturnSubPen || "";
    state.activeMachine = null;
    state.machineOverview = null;
    state.machineAppsFilter = "known";
    state.machineReturnSubPen = "";
    state.editingInlineKey = "";
    clearArmedButtons();
    els.machineDetailView.hidden = true;
    els.penWorkspace.hidden = false;
    if (returnView === "subpen" && returnSubPen) {
      openSubPenView(returnSubPen);
    } else {
      setActiveView(returnView);
    }
    refreshCurrentPen(true);
    loadMyServers(true);
  }

  async function loadMachineOverview() {
    const m = state.activeMachine;
    if (!m || !m.consoleFQDN || !m.primaryZone) return;
    const reqPrimaryZone = m.primaryZone;
    const reqFQDN = m.consoleFQDN;
    const reqSeq = ++state.machineReqSeq;
    els.machineRefreshBtn.disabled = true;
    els.machineDetailError.hidden = true;
    try {
      const ov = await apiPost("/api/servers/overview", {
        primary_zone: reqPrimaryZone,
        console_fqdn: reqFQDN,
        all: true,
      });
      if (
        !state.activeMachine ||
        state.activeMachine.primaryZone !== reqPrimaryZone ||
        state.activeMachine.consoleFQDN !== reqFQDN ||
        reqSeq !== state.machineReqSeq
      ) {
        return;
      }
      state.machineOverview = ov;
      if (Array.isArray(ov && ov.pens) && ov.pens.length > 0) {
        state.activeMachine.pens = ov.pens;
      }
      renderMachineDetail(ov);
    } catch (err) {
      if (
        !state.activeMachine ||
        state.activeMachine.primaryZone !== reqPrimaryZone ||
        state.activeMachine.consoleFQDN !== reqFQDN ||
        reqSeq !== state.machineReqSeq
      ) {
        return;
      }
      els.machineDetailError.textContent = "Could not reach this server: " + err.message;
      els.machineDetailError.hidden = false;
      els.machineSharesList.replaceChildren(
        el("div", "empty-state", "Make sure this server is turned on and connected, then click Refresh.")
      );
      els.machineAppsList.replaceChildren();
    } finally {
      if (reqSeq === state.machineReqSeq) {
        els.machineRefreshBtn.disabled = false;
      }
    }
  }

  function getLocalPenZones() {
    const set = new Set();
    if (Array.isArray(state.pens)) {
      state.pens.forEach((p) => {
        const z = String((p && p.zone) || "").trim().toLowerCase().replace(/\.$/, "");
        if (z) set.add(z);
      });
    }
    return set;
  }

  function isTrustedShareZone(zone, primaryZoneLower, localPenZones, penByZone) {
    if (!zone || !localPenZones.has(zone)) return false;
    if (zone === primaryZoneLower) return true;
    const info = penByZone.get(zone);
    return Boolean(info && info.verified_in_pen === true);
  }

  function renderMachineDetail(ov) {
    const m = state.activeMachine;
    if (!m) return;

    els.machineDetailName.textContent = m.displayName || ov.hostname || "Server";
    els.machineDetailStatus.replaceChildren(makeBadge("green", "Online", true));
    const metaBits = [];
    if (ov.hostname && ov.hostname !== m.displayName) metaBits.push(ov.hostname);
    if (ov.platform) metaBits.push(formatPlatform(ov.platform));
    els.machineDetailMeta.textContent = metaBits.join(" · ");

    const pensList = getActiveMachinePens();
    renderMachineDetailPens(pensList);

    const localPenZones = getLocalPenZones();
    const penByZone = new Map();
    const consoleFQDNs = new Set();
    const primaryZoneLower = String(m.primaryZone || state.activeZone || "").trim().toLowerCase().replace(/\.$/, "");
    const topConsole = String(ov.console_fqdn || m.consoleFQDN || "").trim().toLowerCase().replace(/\.$/, "");
    if (topConsole) consoleFQDNs.add(topConsole);
    pensList.forEach((p) => {
      const pz = String((p && p.zone) || "").trim().toLowerCase().replace(/\.$/, "");
      if (pz) penByZone.set(pz, p);
      const cf = String((p && p.console_fqdn) || "").trim().toLowerCase().replace(/\.$/, "");
      if (cf) consoleFQDNs.add(cf);
    });

    // Show ALL active non-console shares across connected pens, plus active game/TCP-UDP port shares.
    const rawShares = Array.isArray(ov.shares) ? ov.shares : [];
    const shares = rawShares.filter((sh) => {
      const fqdn = String(sh.fqdn || "").trim().toLowerCase().replace(/\.$/, "");
      if (!fqdn || consoleFQDNs.has(fqdn)) return false;
      const shZone = String(sh.zone || primaryZoneLower).trim().toLowerCase().replace(/\.$/, "");
      return Boolean(safePenSiteURL(fqdn, shZone));
    });
    const rawPortShares = Array.isArray(ov.port_shares) ? ov.port_shares : [];
    const machinePortShares = rawPortShares
      .filter((ps) => {
        if (!ps || typeof ps !== "object") return false;
        const psZone = String(ps.zone || primaryZoneLower).trim().toLowerCase().replace(/\.$/, "");
        return psZone === primaryZoneLower;
      })
      .map(normalizePortShare)
      .filter(Boolean);

    els.machineSharesList.replaceChildren();
    if (!shares.length && !machinePortShares.length) {
      const empty = el("div", "empty-state");
      empty.appendChild(
        el("span", "", "Nothing is shared from this server yet. Pick a folder or a running app below.")
      );
      els.machineSharesList.appendChild(empty);
    } else {
      shares.forEach((sh) => {
        const card = el("div", "row-card");
        const main = el("div", "row-main");
        const left = el("div", "row-left");
        const titleLine = el("div", "row-title-line");

        const shZone = String(sh.zone || primaryZoneLower).trim().toLowerCase().replace(/\.$/, "");
        const trustedZone = isTrustedShareZone(shZone, primaryZoneLower, localPenZones, penByZone) ? shZone : "";
        const penInfo = penByZone.get(shZone) || null;
        const penShort = (penInfo && penInfo.short_name) || sh.pen_short || shortPenLabel(shZone);
        const penNodePubHex = String((penInfo && penInfo.node_pubkey_hex) || "").trim().toLowerCase();
        const isPrimaryShare = Boolean(trustedZone) && shZone === primaryZoneLower;

        const shareURL = safePenSiteURL(sh.fqdn, trustedZone) || "";
        const title = sh.note && sh.private ? sh.note : (sh.name || sh.fqdn);
        const titleLink = makeSafeHttpsLink("row-title-link", title, shareURL);
        if (titleLink) titleLine.appendChild(titleLink);
        else titleLine.appendChild(el("span", "row-title", title));

        if (sh.folder) {
          titleLine.appendChild(makeBadge("gold", "Folder", false));
        } else {
          titleLine.appendChild(makeBadge("muted", "App", false));
        }
        const shSubPen = String(sh.subpen || "").trim().toLowerCase();
        if (penShort && shSubPen) {
          titleLine.appendChild(makeBadge(isPrimaryShare ? "gold" : "muted", penShort + " / " + shSubPen, false));
        } else if (penShort) {
          titleLine.appendChild(makeBadge(isPrimaryShare ? "gold" : "muted", penShort, false));
        }
        left.appendChild(titleLine);

        const meta = el("div", "row-meta");
        if (sh.target) meta.appendChild(el("code", "", sh.target));
        if (shareURL) meta.appendChild(el("span", "", "→ " + shareURL));
        if (sh.note && !sh.private) meta.appendChild(el("span", "", "· " + sh.note));
        left.appendChild(meta);

        const right = el("div", "row-right");
        const openA = makeSafeHttpsLink("btn btn-secondary btn-sm", "Open ↗", shareURL);
        if (openA) right.appendChild(openA);
        if (shareURL) {
          const copyBtn = el("button", "btn btn-secondary btn-sm", "Copy URL");
          copyBtn.type = "button";
          copyBtn.addEventListener("click", () => copyText(shareURL, copyBtn, "Copy URL"));
          right.appendChild(copyBtn);
        }

        const canStopCrossPen =
          Boolean(trustedZone) &&
          (isPrimaryShare ||
            (penInfo && penInfo.verified_in_pen === true && penInfo.can_share !== false && Boolean(penNodePubHex)));
        const stopBtn = el("button", "btn btn-danger btn-sm", "Stop sharing");
        stopBtn.type = "button";
        if (!canStopCrossPen) {
          stopBtn.disabled = true;
          stopBtn.title = "Join and verify this server in " + (penShort || shZone) + " on a signing device to stop this share.";
        } else {
          stopBtn.addEventListener("click", async () => {
            if (!pressTwice("stop-share:" + shZone + ":" + sh.fqdn, stopBtn, "Click again to stop")) {
              return;
            }
            stopBtn.disabled = true;
            stopBtn.textContent = "Stopping…";
            try {
              const res = await apiPost("/api/servers/stop-share", {
                primary_zone: m.primaryZone,
                console_fqdn: m.consoleFQDN,
                target_zone: shZone,
                target_node_pubkey_hex: penNodePubHex,
                fqdn: sh.fqdn,
                name: sh.name || "",
              });
              if (res && res.warning) {
                showToast("Stopped sharing " + (sh.name || sh.fqdn) + ". " + res.warning, {
                  isError: true,
                  durationMs: 9000,
                });
              } else {
                showToast("Stopped sharing " + (sh.name || sh.fqdn) + ".");
              }
              await loadMachineOverview();
              loadMyServers(true);
            } catch (err) {
              showToast("Could not stop share: " + err.message, { isError: true });
              stopBtn.disabled = false;
              stopBtn.textContent = "Stop sharing";
            }
          });
        }
        right.appendChild(stopBtn);

        main.appendChild(left);
        main.appendChild(right);
        card.appendChild(main);
        els.machineSharesList.appendChild(card);
      });

      machinePortShares.forEach((ps) => {
        const card = el("div", "row-card");
        const main = el("div", "row-main");
        const left = el("div", "row-left");
        const titleLine = el("div", "row-title-line");

        titleLine.appendChild(el("span", "row-title", ps.name));
        titleLine.appendChild(makeBadge("gold", formatProtoBadge(ps.proto, ps.ports), false));
        titleLine.appendChild(makeBadge("muted", "Game / Port", false));
        const penShort = shortPenLabel(primaryZoneLower);
        if (penShort && ps.subpen) {
          titleLine.appendChild(makeBadge("gold", penShort + " / " + ps.subpen, false));
        } else if (penShort) {
          titleLine.appendChild(makeBadge("gold", penShort, false));
        }
        left.appendChild(titleLine);

        const meta = el("div", "row-meta");
        meta.appendChild(el("code", "", ps.proto + ":" + formatPortRange(ps.ports)));
        if (ps.note) meta.appendChild(el("span", "", "· " + ps.note));
        left.appendChild(meta);

        const right = el("div", "row-right");
        const stopBtn = el("button", "btn btn-danger btn-sm", "Stop sharing");
        stopBtn.type = "button";
        stopBtn.addEventListener("click", async () => {
          if (!pressTwice("stop-port-share:" + ps.key, stopBtn, "Click again to stop")) {
            return;
          }
          stopBtn.disabled = true;
          stopBtn.textContent = "Stopping…";
          try {
            const stopPayload = {
              primary_zone: m.primaryZone,
              console_fqdn: m.consoleFQDN,
              target_zone: primaryZoneLower,
              name: ps.name,
            };
            if (ps.subpen) stopPayload.subpen = ps.subpen;
            if (ps.id > 0) stopPayload.id = ps.id;
            const res = await apiPost("/api/servers/port-share/stop", stopPayload);
            if (res && res.warning) {
              showToast("Stopped sharing " + ps.name + ". " + res.warning, {
                isError: true,
                durationMs: 9000,
              });
            } else {
              showToast("Stopped sharing " + ps.name + ".");
            }
            await loadMachineOverview();
            loadMyServers(true);
          } catch (err) {
            showToast("Could not stop port share: " + err.message, { isError: true });
            stopBtn.disabled = false;
            stopBtn.textContent = "Stop sharing";
          }
        });
        right.appendChild(stopBtn);

        main.appendChild(left);
        main.appendChild(right);
        card.appendChild(main);
        els.machineSharesList.appendChild(card);
      });
    }

    // Running apps on this server
    renderMachineApps(ov);
  }

  function syncMachineAppsFilterPills(knownCount, allCount) {
    const showAll = state.machineAppsFilter === "all";
    els.machineFilterKnown.textContent = "Known apps (" + knownCount + ")";
    els.machineFilterAll.textContent = "All ports (" + allCount + ")";
    els.machineFilterKnown.classList.toggle("active", !showAll);
    els.machineFilterKnown.setAttribute("aria-selected", String(!showAll));
    els.machineFilterKnown.setAttribute("aria-pressed", String(!showAll));
    els.machineFilterAll.classList.toggle("active", showAll);
    els.machineFilterAll.setAttribute("aria-selected", String(showAll));
    els.machineFilterAll.setAttribute("aria-pressed", String(showAll));
  }

  function renderMachineApps(ov) {
    const m = state.activeMachine;
    const primaryZoneLower = String((m && m.primaryZone) || state.activeZone || "").trim().toLowerCase().replace(/\.$/, "");
    const pensList = getActiveMachinePens();
    const localPenZones = getLocalPenZones();
    const penByZone = new Map();
    pensList.forEach((p) => {
      const pz = String((p && p.zone) || "").trim().toLowerCase().replace(/\.$/, "");
      if (pz) penByZone.set(pz, p);
    });
    const multiPen = pensList.length > 1;
    const allServers = Array.isArray(ov && ov.servers) ? ov.servers : [];
    const knownServers = allServers.filter((s) => Boolean(s && (s.known_app || s.game_label)));
    const showAll = state.machineAppsFilter === "all";

    syncMachineAppsFilterPills(knownServers.length, allServers.length);

    const visibleServers = showAll ? allServers : knownServers;

    els.machineAppsList.replaceChildren();
    if (!allServers.length) {
      els.machineAppsList.appendChild(
        el(
          "div",
          "empty-state",
          "No running apps detected right now. Start an app on this server and click Refresh, or share a folder above."
        )
      );
      return;
    }
    if (!showAll && !knownServers.length) {
      const empty = el("div", "empty-state");
      empty.appendChild(
        el(
          "span",
          "",
          "No recognized web apps detected. Switch to All ports (" +
            allServers.length +
            ") to view other listening ports, or use Share a port or app to enter a port directly."
        )
      );
      const switchBtn = el("button", "btn btn-secondary btn-sm", "View All ports (" + allServers.length + ")");
      switchBtn.type = "button";
      switchBtn.addEventListener("click", () => {
        state.machineAppsFilter = "all";
        renderMachineApps(ov);
      });
      empty.appendChild(switchBtn);
      els.machineAppsList.appendChild(empty);
      return;
    }

    visibleServers.forEach((srv) => {
      const card = el("div", "row-card");
      const main = el("div", "row-main");
      const left = el("div", "row-left");
      const titleLine = el("div", "row-title-line");

      titleLine.appendChild(el("span", "row-title", srv.game_label || srv.label || "App on port " + srv.port));
      const srvProto = String(srv.proto || "").trim().toLowerCase();
      titleLine.appendChild(el("code", "", (srvProto ? srvProto.toUpperCase() + " " : "Port ") + srv.port));
      if (srv.game_label) {
        titleLine.appendChild(makeBadge("gold", srv.game_label, false));
      }

      // Plain-English badges — zero IP/bind-address jargon.
      if (srv.blocked) {
        titleLine.appendChild(makeBadge("red", "Cannot be shared", false));
      } else if (srv.exposure === "loopback") {
        titleLine.appendChild(makeBadge("green", "Local only", true));
      } else if (srv.exposure === "lan") {
        titleLine.appendChild(makeBadge("amber", "Wi-Fi / LAN", true));
      } else {
        titleLine.appendChild(makeBadge("muted", "Local app", true));
      }
      if (srv.system_noise) {
        titleLine.appendChild(makeBadge("muted", "Background service", false));
      }
      left.appendChild(titleLine);

      if (srv.process || (srv.blocked && srv.blocked_reason)) {
        const meta = el("div", "row-meta");
        if (srv.process) meta.appendChild(el("span", "", srv.process));
        if (srv.blocked && srv.blocked_reason) meta.appendChild(el("span", "", "· " + srv.blocked_reason));
        left.appendChild(meta);
      }

      const right = el("div", "row-right");
      if (Array.isArray(srv.shared_as) && srv.shared_as.length) {
        srv.shared_as.forEach((ref) => {
          const refZone = String(ref.zone || primaryZoneLower).trim().toLowerCase().replace(/\.$/, "");
          const refSubPen = String(ref.subpen || "").trim().toLowerCase();
          const trustedRefZone = isTrustedShareZone(refZone, primaryZoneLower, localPenZones, penByZone) ? refZone : "";
          const refPrefix =
            ref.name && refSubPen && !String(ref.name).includes(".")
              ? ref.name + "." + refSubPen
              : ref.name;
          const refFQDN = ref.fqdn || (refPrefix && trustedRefZone ? refPrefix + "." + trustedRefZone : "");
          const safeRefURL = safePenSiteURL(refFQDN, trustedRefZone);
          if (!safeRefURL) return;
          let scopeSuffix = "";
          if (multiPen && refZone) {
            scopeSuffix = " (" + shortPenLabel(refZone) + (refSubPen ? " / " + refSubPen : "") + ")";
          } else if (refSubPen) {
            scopeSuffix = " (" + refSubPen + ")";
          }
          const refLabel = (ref.name || "Open") + scopeSuffix + " ↗";
          const a = makeSafeHttpsLink("btn btn-secondary btn-sm", refLabel, safeRefURL);
          if (a) right.appendChild(a);
        });
      }

      if (!srv.blocked) {
        const shareBtn = el("button", "btn btn-primary btn-sm", "Share");
        shareBtn.type = "button";
        shareBtn.addEventListener("click", () => {
          const rawProto = String(srv.proto || "").trim().toLowerCase();
          const isGameOrUDP = Boolean(srv.game_label || rawProto === "udp" || rawProto === "tcp+udp");
          if (isGameOrUDP) {
            const gameProto = VALID_PORT_SHARE_PROTOS.has(rawProto) ? rawProto : "tcp";
            const defaultName =
              srv.suggested_name ||
              suggestSiteNameFromPath(srv.game_label || srv.label || srv.process || "");
            openPortModal({
              mode: "game",
              proto: gameProto,
              ports: String(srv.port || ""),
              name: defaultName,
              note: srv.game_label || srv.label || "",
            });
            return;
          }
          openPortModal({
            mode: "web",
            target: srv.target || String(srv.port),
            name: srv.suggested_name || "",
            note: srv.label || "",
          });
        });
        right.appendChild(shareBtn);
      }

      main.appendChild(left);
      main.appendChild(right);
      card.appendChild(main);
      els.machineAppsList.appendChild(card);
    });
  }

  // --- Modal: Share a Folder ---

  function setSubmitButtonBusy(btn, busy, idleLabel, busyLabel) {
    if (!btn) return;
    btn.replaceChildren();
    if (busy) {
      btn.textContent = "";
      const sp = el("span", "spinner");
      sp.setAttribute("aria-hidden", "true");
      btn.appendChild(sp);
      btn.appendChild(document.createTextNode(busyLabel || "Sharing…"));
      btn.setAttribute("aria-busy", "true");
    } else {
      btn.textContent = idleLabel || "Share";
      btn.removeAttribute("aria-busy");
    }
  }

  function setShareStatusBusy(statusEl, textEl, busy, msg) {
    if (textEl) textEl.textContent = busy ? (msg || SHARE_PROGRESS_MSG) : "";
    if (statusEl) statusEl.hidden = !busy;
  }

  function setFolderModalBusy(busy) {
    state.folderShareInFlight = busy;
    setShareStatusBusy(els.folderShareStatus, els.folderShareStatusText, busy);
    els.folderPathInput.disabled = busy;
    if (els.shareFolderPen) els.shareFolderPen.disabled = busy;
    els.folderSiteName.disabled = busy;
    els.folderSiteNote.disabled = busy;
    els.folderGoBtn.disabled = busy;
    els.folderUpBtn.disabled = busy || !state.folderParent;
    els.folderCancelBtn.disabled = busy;
    els.folderModalClose.disabled = busy;
    els.folderShortcuts.querySelectorAll("button").forEach((b) => {
      b.disabled = busy;
    });
    els.folderList.querySelectorAll("button").forEach((b) => {
      b.disabled = busy;
    });
    setSubmitButtonBusy(els.folderSubmitBtn, busy, "Share", "Sharing…");
    if (busy) {
      els.folderSubmitBtn.disabled = true;
    } else {
      updateFolderSubmitEnabled();
    }
  }

  function updateFolderPreview() {
    const targetPen = getSelectedSharePen(els.shareFolderPen);
    const zone = targetPen.zone || getPenInfo().zone;
    const clean = els.folderSiteName.value.trim().toLowerCase();
    if (!zone) {
      els.folderUrlPreview.textContent = "Letters, numbers, and dashes.";
      return;
    }
    if (targetPen.subpen) {
      els.folderUrlPreview.textContent =
        "Will be available at https://" + (clean || "<name>") + "." + targetPen.subpen + "." + zone + "/";
    } else {
      els.folderUrlPreview.textContent = "Will be available at https://" + (clean || "<name>") + "." + zone;
    }
  }

  function isBareHomeRootPath(pathVal) {
    if (!state.folderRoot) return false;
    const norm = (v) => String(v || "").replace(/[\\/]+$/, "");
    return norm(pathVal) === norm(state.folderRoot);
  }

  function updateFolderSubmitEnabled() {
    if (state.folderShareInFlight) {
      els.folderSubmitBtn.disabled = true;
      return;
    }
    const cur = els.folderPathInput.value;
    els.folderSubmitBtn.disabled = !cur || isBareHomeRootPath(cur);
  }

  async function openFolderModal() {
    if (!state.activeMachine) return;
    state.folderPath = "";
    state.folderRoot = "";
    state.folderParent = "";
    state.folderNameDirty = false;
    els.folderPathInput.value = "";
    els.folderSiteName.value = "";
    els.folderSiteNote.value = "";
    els.folderBrowseError.hidden = true;
    els.folderShareError.hidden = true;
    populateSharePenSelect(els.shareFolderPen, els.shareFolderPenField, els.shareFolderPenLabel);
    setFolderModalBusy(false);
    els.folderSubmitBtn.disabled = true;
    els.folderModal.hidden = false;
    updateFolderPreview();
    await browseMachineFolder("");
  }

  function closeFolderModal() {
    setFolderModalBusy(false);
    els.folderModal.hidden = true;
  }

  async function browseMachineFolder(reqPath) {
    if (!state.activeMachine) return;
    const reqPrimaryZone = state.activeMachine.primaryZone;
    const reqFQDN = state.activeMachine.consoleFQDN;
    const reqSeq = ++state.folderReqSeq;
    els.folderBrowseError.hidden = true;
    els.folderStatusText.textContent = "Loading folders…";
    try {
      const data = await apiPost("/api/servers/folders", {
        primary_zone: reqPrimaryZone,
        console_fqdn: reqFQDN,
        path: reqPath || "",
      });
      if (
        !state.activeMachine ||
        state.activeMachine.primaryZone !== reqPrimaryZone ||
        state.activeMachine.consoleFQDN !== reqFQDN ||
        reqSeq !== state.folderReqSeq
      ) {
        return;
      }
      state.folderRoot = data.root || "";
      state.folderPath = data.path || "";
      state.folderParent = data.parent || "";

      els.folderPathInput.value = state.folderPath;
      els.folderUpBtn.disabled = state.folderShareInFlight || !state.folderParent;
      const isRoot = isBareHomeRootPath(state.folderPath);
      updateFolderSubmitEnabled();
      els.folderStatusText.textContent = isRoot
        ? "Pick a subfolder to share (your entire home folder cannot be shared)."
        : "Selected folder ready to share:";
      const fc = Number(data.file_count || 0);
      els.folderFileCount.textContent = fc + (fc === 1 ? " file here" : " files here");

      if (!state.folderNameDirty && !isRoot) {
        els.folderSiteName.value = suggestSiteNameFromPath(state.folderPath);
        updateFolderPreview();
      } else if (!state.folderNameDirty && isRoot) {
        els.folderSiteName.value = "";
        updateFolderPreview();
      }

      els.folderShortcuts.replaceChildren();
      (data.shortcuts || []).forEach((sc) => {
        const b = el("button", "btn btn-secondary btn-sm", sc.name);
        b.type = "button";
        b.addEventListener("click", () => browseMachineFolder(sc.path));
        els.folderShortcuts.appendChild(b);
      });

      els.folderList.replaceChildren();
      const dirs = Array.isArray(data.dirs) ? data.dirs : [];
      if (!dirs.length) {
        els.folderList.appendChild(el("div", "empty-state", "No subfolders inside this folder."));
      } else {
        dirs.forEach((d) => {
          const btn = el("button", "folder-item", "📁  " + d.name);
          btn.type = "button";
          btn.addEventListener("click", () => browseMachineFolder(d.path));
          els.folderList.appendChild(btn);
        });
      }
    } catch (err) {
      if (reqSeq !== state.folderReqSeq) return;
      els.folderBrowseError.textContent = err.message;
      els.folderBrowseError.hidden = false;
      els.folderStatusText.textContent = "Could not browse that folder.";
    }
  }

  // --- Modal: Share a Port / App ---

  function setPortModalBusy(busy) {
    state.portShareInFlight = busy;
    const isGame = state.portModalMode === "game";
    setShareStatusBusy(
      els.portShareStatus,
      els.portShareStatusText,
      busy,
      isGame ? GAME_SHARE_PROGRESS_MSG : SHARE_PROGRESS_MSG
    );
    if (els.portModeWeb) els.portModeWeb.disabled = busy;
    if (els.portModeGame) els.portModeGame.disabled = busy;
    els.portTargetInput.disabled = busy;
    if (els.portGameProto) els.portGameProto.disabled = busy;
    if (els.portGamePorts) els.portGamePorts.disabled = busy;
    if (els.portGameFragmented) els.portGameFragmented.disabled = busy;
    if (els.portGameSuggestions) {
      els.portGameSuggestions.querySelectorAll("button").forEach((b) => {
        b.disabled = busy;
      });
    }
    if (els.sharePortPen) els.sharePortPen.disabled = busy;
    els.portSiteName.disabled = busy;
    els.portSiteNote.disabled = busy;
    els.portCancelBtn.disabled = busy;
    els.portModalClose.disabled = busy;
    setSubmitButtonBusy(els.portSubmitBtn, busy, "Share", "Sharing…");
    els.portSubmitBtn.disabled = busy;
  }

  function renderPortGameSuggestions() {
    if (!els.portGameSuggestionsField || !els.portGameSuggestions) return;
    els.portGameSuggestions.replaceChildren();
    const servers =
      state.machineOverview && Array.isArray(state.machineOverview.servers)
        ? state.machineOverview.servers
        : [];
    const seen = new Set();
    const suggestions = [];
    servers.forEach((srv) => {
      if (!srv || srv.blocked) return;
      const rawProto = String(srv.proto || "").trim().toLowerCase();
      const port = Number(srv.port || 0);
      if (!Number.isInteger(port) || port < 1024 || port > 65535) return;
      if (!srv.game_label && rawProto !== "udp" && rawProto !== "tcp+udp") return;
      const proto = VALID_PORT_SHARE_PROTOS.has(rawProto) ? rawProto : "tcp";
      const key = proto + ":" + port;
      if (seen.has(key)) return;
      seen.add(key);
      suggestions.push({
        label: srv.game_label || srv.label || srv.process || ("Port " + port),
        proto,
        ports: String(port),
        name:
          srv.suggested_name ||
          suggestSiteNameFromPath(srv.game_label || srv.label || srv.process || ("game-" + port)),
      });
    });

    els.portGameSuggestionsField.hidden = suggestions.length === 0;
    suggestions.forEach((sg) => {
      const chip = el("button", "member-chip", sg.label + " (" + sg.proto.toUpperCase() + " " + sg.ports + ")");
      chip.type = "button";
      chip.disabled = state.portShareInFlight;
      chip.addEventListener("click", () => {
        if (state.portShareInFlight) return;
        if (els.portGameProto) els.portGameProto.value = sg.proto;
        if (els.portGamePorts) els.portGamePorts.value = sg.ports;
        if (els.portGameFragmentedRow) {
          els.portGameFragmentedRow.hidden = sg.proto === "tcp";
        }
        if (!state.portNameDirty && sg.name) {
          els.portSiteName.value = sg.name;
        }
        if (!els.portSiteNote.value.trim() && sg.label) {
          els.portSiteNote.value = sg.label;
        }
        els.portShareError.hidden = true;
        updatePortPreview();
      });
      els.portGameSuggestions.appendChild(chip);
    });
  }

  function syncPortGameFragmentedVisibility() {
    if (!els.portGameFragmentedRow || !els.portGameProto) return;
    const proto = String(els.portGameProto.value || "udp").trim().toLowerCase();
    els.portGameFragmentedRow.hidden = proto === "tcp";
  }

  function setPortModalMode(mode) {
    const isGame = mode === "game";
    state.portModalMode = isGame ? "game" : "web";
    if (els.portModeWeb) {
      els.portModeWeb.classList.toggle("active", !isGame);
      els.portModeWeb.setAttribute("aria-pressed", String(!isGame));
    }
    if (els.portModeGame) {
      els.portModeGame.classList.toggle("active", isGame);
      els.portModeGame.setAttribute("aria-pressed", String(isGame));
    }
    if (els.portWebTargetField) els.portWebTargetField.hidden = isGame;
    if (els.portGameFields) els.portGameFields.hidden = !isGame;
    if (els.portTargetInput) els.portTargetInput.required = !isGame;
    if (els.portGamePorts) els.portGamePorts.required = isGame;
    if (els.portSiteNameLabel) {
      els.portSiteNameLabel.textContent = isGame ? "Share name" : "Site name";
    }
    if (els.portSiteName) {
      els.portSiteName.placeholder = isGame ? "minecraft, valheim, factorio" : "media, dashboard, wiki";
    }
    if (els.portSiteNote) {
      els.portSiteNote.placeholder = isGame ? "Survival world, Dedicated server" : "Media server, Home dashboard";
    }
    populateSharePenSelect(els.sharePortPen, els.sharePortPenField, els.sharePortPenLabel, {
      primaryOnly: isGame,
    });
    if (isGame) {
      renderPortGameSuggestions();
      syncPortGameFragmentedVisibility();
    }
    els.portShareError.hidden = true;
    updatePortPreview();
  }

  function updatePortPreview() {
    const targetPen = getSelectedSharePen(els.sharePortPen);
    const zone = targetPen.zone || getPenInfo().zone;
    const clean = els.portSiteName.value.trim().toLowerCase();
    if (state.portModalMode === "game") {
      const proto = String((els.portGameProto && els.portGameProto.value) || "udp").trim().toLowerCase();
      const parsed = parseGamePortsInput(els.portGamePorts ? els.portGamePorts.value : "");
      const spec = parsed.ports.length
        ? formatProtoBadge(proto, parsed.ports)
        : proto.toUpperCase() + " <ports>";
      const scope = targetPen.subpen ? " in sub-pen " + targetPen.subpen : "";
      els.portUrlPreview.textContent =
        "Direct P2P game share" + scope + " · " + spec + " (no HTTPS certificate needed)";
      return;
    }
    if (!zone) {
      els.portUrlPreview.textContent = "Letters, numbers, and dashes.";
      return;
    }
    if (targetPen.subpen) {
      els.portUrlPreview.textContent =
        "Will be available at https://" + (clean || "<name>") + "." + targetPen.subpen + "." + zone + "/";
    } else {
      els.portUrlPreview.textContent = "Will be available at https://" + (clean || "<name>") + "." + zone;
    }
  }

  function openPortModal(prefill) {
    if (!state.activeMachine) return;
    const p = prefill || {};
    const mode = p.mode === "game" ? "game" : "web";
    state.portNameDirty = Boolean(p.name);
    els.portTargetInput.value = p.target || "";
    if (els.portGameProto) {
      const proto = String(p.proto || "udp").trim().toLowerCase();
      els.portGameProto.value = VALID_PORT_SHARE_PROTOS.has(proto) ? proto : "udp";
    }
    if (els.portGamePorts) els.portGamePorts.value = p.ports || "";
    if (els.portGameFragmented) els.portGameFragmented.checked = Boolean(p.allowFragmentedUDP);
    els.portSiteName.value = p.name || "";
    els.portSiteNote.value = p.note || "";
    els.portShareError.hidden = true;
    setPortModalMode(mode);
    setPortModalBusy(false);
    els.portModal.hidden = false;
    if (mode === "game") {
      (els.portGamePorts && !els.portGamePorts.value ? els.portGamePorts : els.portSiteName).focus();
    } else {
      (els.portTargetInput.value ? els.portSiteName : els.portTargetInput).focus();
    }
  }

  function closePortModal() {
    setPortModalBusy(false);
    els.portModal.hidden = true;
  }

  // --- Loading & Auto-Polling ---

  function shouldPausePoll() {
    if (document.hidden) return true;
    if (!state.bearerToken || !state.activeZone) return true;
    if (state.pollInFlight) return true;
    if (state.armedButtons.size > 0) return true;
    if (state.confirmingRejectKeys.size > 0) return true;
    if (state.editingInlineKey !== "") return true;
    if (
      state.subpenEditOpen ||
      state.subpenDeleteOpen ||
      Boolean(state.subpenPendingForceRemove) ||
      state.subpenMemberSearch !== ""
    ) {
      return true;
    }
    if (
      !els.folderModal.hidden ||
      !els.portModal.hidden ||
      !els.dangerConfirmModal.hidden ||
      (els.createSubpenModal && !els.createSubpenModal.hidden) ||
      Boolean(state.pendingApprovePortShare) ||
      Boolean(state.pendingApproveSite)
    ) {
      return true;
    }
    const active = document.activeElement;
    if (active && (active.tagName === "INPUT" || active.tagName === "TEXTAREA" || active.tagName === "SELECT")) {
      return true;
    }
    return false;
  }

  function stopPolling() {
    if (state.pollTimer) {
      clearInterval(state.pollTimer);
      state.pollTimer = null;
    }
  }

  function schedulePoll() {
    stopPolling();
    if (!state.bearerToken || !state.activeZone) return;
    if (els.penWorkspace.hidden || !els.machineDetailView.hidden) return;
    const liveViews =
      state.activeView === "home" ||
      state.activeView === "subpen" ||
      state.activeView === "servers" ||
      state.activeView === "devices";
    if (!liveViews) return;

    const waitingForEnrollment =
      (state.activeView === "servers" && Boolean(state.connectCode)) ||
      (state.activeView === "devices" && Boolean(state.addDeviceLink || state.addDeviceToken || state.addDeviceCLI));
    const interval = waitingForEnrollment ? CONNECT_POLL_MS : HOME_POLL_MS;
    state.pollTimer = setInterval(async () => {
      if (shouldPausePoll()) return;
      state.pollInFlight = true;
      try {
        await refreshCurrentPen(true);
      } catch (_err) {
        // Soft background poll stays quiet on transient network blips.
      } finally {
        state.pollInFlight = false;
      }
    }, interval);
  }

  async function selectPen(zone) {
    if (!zone) return;
    if (zone === state.activeZone && els.machineDetailView.hidden && state.overview) {
      if (state.activeView === "my-servers") {
        setActiveView("home");
      }
      return;
    }
    stopPolling();
    state.activeZone = zone;
    if (state.activeView === "my-servers") {
      state.activeView = "home";
    }
    state.overview = null;
    state.activeMachine = null;
    state.machineOverview = null;
    resetPenTransientState();
    els.machineDetailView.hidden = true;
    els.penUnavailable.hidden = true;
    els.penWorkspace.hidden = true;
    renderPenSwitcher();
    renderPenLockHeaderPill();
    const summary = getActivePenSummary();
    if (summary && summary.running && summary.supports_dashboard) {
      showPenLoading(summary.short_name || shortPenLabel(zone));
    }
    await refreshCurrentPen(false);
    setActiveView(state.activeView);
    schedulePoll();
  }

  async function refreshCurrentPen(soft) {
    const reqZone = state.activeZone;
    const reqSeq = ++state.penReqSeq;
    const summary = getActivePenSummary();
    if (!summary) {
      showPenUnavailable(
        "No pens connected yet",
        "Join a Hogman pen first with 'hogman join', then reopen this dashboard.",
        true
      );
      return;
    }
    if (!summary.running || !summary.supports_dashboard) {
      state.overview = null;
      renderPenLockHeaderPill();
      const label = summary.short_name || summary.zone;
      const heading = !summary.running
        ? label + " is offline"
        : summary.error && /timed out/i.test(summary.error)
          ? label + " timed out"
          : label + " needs an update";
      showPenUnavailable(
        heading,
        summary.error || "Start this pen and click Try again.",
        true
      );
      return;
    }

    if (!soft) {
      els.refreshBtn.disabled = true;
      els.refreshBtn.textContent = "Refreshing…";
      if (!state.overview) {
        showPenLoading(summary.short_name || shortPenLabel(reqZone));
      }
    }
    try {
      const ov = await apiGet("/api/pens/" + encodeURIComponent(reqZone) + "/overview");
      if (reqZone !== state.activeZone || reqSeq !== state.penReqSeq) {
        return;
      }
      state.overview = ov;
      els.authBanner.hidden = true;

      const pen = getPenInfo();
      const pendingRaw = Array.isArray(ov.pending_approvals) ? ov.pending_approvals : [];
      const pending = pendingRaw.map(normalizePendingApproval);
      const livePendingKeys = new Set(pending.map((item) => item.key));
      state.confirmingRejectKeys.forEach((k) => {
        if (!livePendingKeys.has(k)) state.confirmingRejectKeys.delete(k);
      });
      const pendingServers = pending.filter((item) => item.isServer);
      const pendingDevices = pending.filter((item) => !item.isServer);
      const machinesRaw = Array.isArray(ov.machines) ? ov.machines : [];
      const machines = machinesRaw.map((m) => normalizeMachine(m, pen.zone));
      const sitesRaw = Array.isArray(ov.sites) ? ov.sites : [];
      const sites = sitesRaw.map((s) => normalizeSite(s, pen.zone));
      const portSharesRaw = Array.isArray(ov.port_shares) ? ov.port_shares : [];
      const portShares = portSharesRaw.map(normalizePortShare).filter(Boolean);
      const livePortShareKeys = new Set(portShares.map((ps) => ps.key));
      Object.keys(state.tunnelErrors).forEach((k) => {
        if (!livePortShareKeys.has(k)) delete state.tunnelErrors[k];
      });
      portShares.forEach((ps) => {
        if (ps.tunnel && ps.tunnel.status === "active") {
          delete state.tunnelErrors[ps.key];
        }
      });
      const subpens = getSubPens();

      // Update top-bar pen pill pending badge (deduplicating site approvals matching server.go).
      const seenSiteKeys = new Set();
      let sitePending = 0;
      machines.forEach((m) => {
        if (!m.needsSiteApproval) return;
        const key = String(m.consoleFQDN || "").trim().toLowerCase();
        if (key) {
          if (seenSiteKeys.has(key)) return;
          seenSiteKeys.add(key);
        }
        sitePending++;
      });
      sites.forEach((s) => {
        if (!s.needsSiteApproval) return;
        const key = String(s.fqdn || s.shortName || "").trim().toLowerCase();
        if (key) {
          if (seenSiteKeys.has(key)) return;
          seenSiteKeys.add(key);
        }
        sitePending++;
      });
      const portSharePending = portShares.filter((ps) => ps.needsApproval).length;
      const ovPendingCount = Number(ov.pending_count || 0);
      summary.pending_count = Math.max(
        pending.length + sitePending + portSharePending,
        Number.isFinite(ovPendingCount) ? ovPendingCount : 0
      );
      renderPenSwitcher();
      renderPenLockHeaderPill();

      // Update circular sidebar notification badges & sub-pen tree.
      const serverActionCount =
        pendingServers.length + machines.filter((m) => m.needsSiteApproval).length;
      updateSidebarBadge(els.badgeServers, serverActionCount);
      updateSidebarBadge(els.badgeDevices, pendingDevices.length);
      renderSidebarSubPens(subpens, sites, portShares);

      els.penLoading.hidden = true;
      els.penUnavailable.hidden = true;
      if (!state.activeMachine) {
        els.penWorkspace.hidden = false;
      }

      const me = getMeInfo();
      const canSign = canPerformPenLockSigning();
      const showPenBanners = state.activeView !== "my-servers";
      els.nonSignerBanner.hidden = !(showPenBanners && me.isAdmin && !canSign);
      els.navMembers.hidden = !me.isAdmin;
      els.navActivity.hidden = !me.isAdmin;
      if ((state.activeView === "members" || state.activeView === "activity") && !me.isAdmin) {
        setActiveView("home");
      }
      if (state.activeView === "subpen" && !findSubPen(state.activeSubPenSlug)) {
        state.activeSubPenSlug = "";
        setActiveView("home");
      }
      if (els.viewSubpen) {
        els.viewSubpen.hidden = state.activeView !== "subpen";
      }

      if (showPenBanners) {
        renderBillingBanner();
      } else {
        els.billingBanner.hidden = true;
      }
      renderHome(machines, sites, subpens, portShares);
      if (state.activeView === "subpen") {
        renderSubPenView();
      }
      renderServers(pendingServers, machines);
      renderDevices(pendingDevices);
      renderMembers();
      renderSettings();
      if (!soft && state.activeView === "activity" && me.isAdmin) {
        loadActivity(true);
      }
    } catch (err) {
      if (reqZone !== state.activeZone || reqSeq !== state.penReqSeq) {
        return;
      }
      els.penLoading.hidden = true;
      if (err.status === 401) {
        return;
      }
      if (!soft) {
        showToast("Could not load pen details: " + err.message, { isError: true });
      }
      if (!state.overview) {
        const label = (summary && summary.short_name) || shortPenLabel(reqZone);
        showPenUnavailable(
          "Could not load " + label,
          err.message || "Could not reach this pen right now. Click Try again.",
          true
        );
      }
    } finally {
      if (!soft && reqSeq === state.penReqSeq) {
        els.refreshBtn.disabled = false;
        els.refreshBtn.textContent = "Refresh";
      }
    }
  }

  async function loadPensAndOverview(soft) {
    if (!soft) {
      els.refreshBtn.disabled = true;
      els.refreshBtn.textContent = "Refreshing…";
      if (!state.overview) {
        showPenLoading("pens");
      }
    }
    try {
      const data = await apiGet("/api/pens");
      state.pens = Array.isArray(data.pens) ? data.pens : [];
      if (!state.pens.length) {
        state.activeZone = "";
        state.overview = null;
        resetPenTransientState();
        renderPenSwitcher();
        renderPenLockHeaderPill();
        showPenUnavailable(
          "No pens connected yet",
          "Join a Hogman pen first with 'hogman join', then refresh this page.",
          true
        );
        return;
      }
      const stillPresent = state.pens.some((p) => p.zone === state.activeZone);
      if (!stillPresent) {
        state.activeZone = data.default_pen || state.pens[0].zone;
        state.overview = null;
        state.activeMachine = null;
        state.machineOverview = null;
        resetPenTransientState();
        els.machineDetailView.hidden = true;
        els.penWorkspace.hidden = true;
        els.penUnavailable.hidden = true;
        renderPenLockHeaderPill();
      }
      renderPenSwitcher();
      await Promise.all([refreshCurrentPen(soft), loadMyServers(soft)]);
      schedulePoll();
    } catch (err) {
      els.penLoading.hidden = true;
      if (err.status !== 401) {
        showToast("Could not load joined pens: " + err.message, { isError: true });
        if (!state.overview) {
          showPenUnavailable(
            "Could not load dashboard",
            err.message || "Could not reach your local Hogman agent. Click Try again.",
            true
          );
        }
      }
    } finally {
      if (!soft) {
        els.refreshBtn.disabled = false;
        els.refreshBtn.textContent = "Refresh";
      }
    }
  }

  // --- Event Wiring ---

  els.refreshBtn.addEventListener("click", () => {
    if (state.activeMachine) {
      loadMachineOverview();
    } else {
      loadPensAndOverview(false);
    }
  });

  const wiredNavItems = new Set();
  els.sidebarNav.querySelectorAll(".nav-item").forEach((btn) => {
    wiredNavItems.add(btn);
    btn.addEventListener("click", () => setActiveView(btn.dataset.view));
  });
  if (els.navMyServers && !wiredNavItems.has(els.navMyServers)) {
    els.navMyServers.addEventListener("click", () => setActiveView("my-servers"));
  }

  // Inline Connect a server events (Servers view)
  els.connectServerToggle.addEventListener("click", () => {
    const serverCount = getCurrentMachineCount();
    const isCurrentlyExpanded = isConnectPanelExpanded(serverCount);
    state.connectPanelExpanded = !isCurrentlyExpanded;
    syncConnectPanelExpanded(serverCount);
  });
  els.connectOsUnix.addEventListener("click", () => {
    state.connectOS = "unix";
    renderConnectOSContent();
  });
  els.connectOsWin.addEventListener("click", () => {
    state.connectOS = "win";
    renderConnectOSContent();
  });
  els.connectInstallCopy.addEventListener("click", () =>
    copyText(els.connectInstallCmd.textContent, els.connectInstallCopy, "Copy")
  );
  els.connectCodeCopy.addEventListener("click", () =>
    copyText(formatConnectCommand(state.connectCode), els.connectCodeCopy, "Copy command")
  );
  els.connectGenCodeBtn.addEventListener("click", async () => {
    if (!state.activeZone) return;
    const reqZone = state.activeZone;
    const reqSeq = ++state.connectReqSeq;
    state.connectGenInFlight = true;
    els.connectCodeError.hidden = true;
    els.connectGenCodeBtn.disabled = true;
    els.connectGenCodeBtn.textContent = "Generating…";
    try {
      const res = await apiPost("/api/pens/" + encodeURIComponent(reqZone) + "/connect-code", {});
      if (reqZone !== state.activeZone || reqSeq !== state.connectReqSeq) {
        return;
      }
      const token = String((res && res.token) || "").trim();
      if (!token || !SAFE_CONNECT_TOKEN_RE.test(token)) {
        throw new Error("Setup code returned in an unexpected format.");
      }
      state.connectCode = token;
      state.connectBaselinePendingKeys = snapshotPendingKeys();
      if (state.connectPanelExpanded === false) {
        state.connectPanelExpanded = null;
      }
      renderConnectCommand();
      syncConnectPanelExpanded(getCurrentMachineCount());
      els.connectCodeExpiry.textContent = formatExpiresIn(res.expires_at);
      els.connectGenCodeBtn.textContent = "Generate a new command";
      schedulePoll();
    } catch (err) {
      if (reqZone !== state.activeZone || reqSeq !== state.connectReqSeq) {
        return;
      }
      els.connectCodeError.textContent = err.message;
      els.connectCodeError.hidden = false;
      els.connectGenCodeBtn.textContent = state.connectCode ? "Generate a new command" : "Generate setup command";
    } finally {
      if (reqSeq === state.connectReqSeq) {
        state.connectGenInFlight = false;
        els.connectGenCodeBtn.disabled = !canApproveOwnPenLockDevices();
      }
    }
  });

  // Inline Add a device events (Devices view)
  els.addDeviceBtn.addEventListener("click", requestAddDeviceLink);
  els.addDeviceLinkCopy.addEventListener("click", () =>
    copyText(state.addDeviceLink, els.addDeviceLinkCopy, "Copy link")
  );
  els.addDeviceShortCopy.addEventListener("click", () =>
    copyText(state.addDeviceShort, els.addDeviceShortCopy, "Copy")
  );
  els.addDeviceCliCopy.addEventListener("click", () =>
    copyText(state.addDeviceCLI, els.addDeviceCliCopy, "Copy command")
  );

  // Inline Invite a person events (Members view)
  els.inviteCmdCopy.addEventListener("click", () =>
    copyText(state.inviteCmd, els.inviteCmdCopy, "Copy command")
  );
  els.inviteTokenCopy.addEventListener("click", () =>
    copyText(state.inviteToken, els.inviteTokenCopy, "Copy code")
  );
  els.inviteForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeZone) return;
    const handle = els.inviteHandle.value.trim().toLowerCase();
    const role = els.inviteRole.value || "member";
    if (!handle) return;
    const reqZone = state.activeZone;
    const reqSeq = ++state.inviteReqSeq;
    state.inviteInFlight = true;
    els.inviteError.hidden = true;
    els.inviteSubmitBtn.disabled = true;
    els.inviteSubmitBtn.textContent = "Creating…";
    try {
      const res = await apiPost("/api/pens/" + encodeURIComponent(reqZone) + "/invite", {
        handle: handle,
        role: role,
      });
      if (reqZone !== state.activeZone || reqSeq !== state.inviteReqSeq) {
        return;
      }
      const token = String((res && res.token) || "").trim();
      const cmd = formatInviteCommand(token);
      if (!token || !cmd) {
        throw new Error("Invite code returned in an unexpected format.");
      }
      state.inviteToken = token;
      state.inviteCmd = cmd;
      const invitedHandle = (res && res.handle) || handle;
      const expText = res && res.expires_at_unix ? " · " + formatExpiresIn(res.expires_at_unix) : "";
      els.inviteResultLabel.textContent = "One-time invite command for " + invitedHandle + " (works once" + expText + ")";
      els.inviteCmdValue.textContent = cmd;
      els.inviteResultBox.hidden = false;
      els.inviteHandle.value = "";
      els.inviteSubmitBtn.textContent = "Create another invite";
      showToast("Created invite for " + invitedHandle + ".");
    } catch (err) {
      if (reqZone !== state.activeZone || reqSeq !== state.inviteReqSeq) {
        return;
      }
      els.inviteError.textContent = err.message;
      els.inviteError.hidden = false;
      els.inviteSubmitBtn.textContent = state.inviteCmd ? "Create another invite" : "Create invite code";
    } finally {
      if (reqSeq === state.inviteReqSeq) {
        state.inviteInFlight = false;
        els.inviteSubmitBtn.disabled = !canPerformPenLockSigning();
      }
    }
  });

  // Activity view events
  els.activityRefreshBtn.addEventListener("click", () => loadActivity(true));
  els.activityMoreBtn.addEventListener("click", () => {
    state.auditShown += 25;
    renderActivity();
  });

  // Delete pen danger panel events
  els.penDeleteOpenBtn.addEventListener("click", () => {
    els.penDeleteOpenRow.hidden = true;
    els.penDeleteForm.hidden = false;
    els.penDeleteError.hidden = true;
    els.penDeleteInput.value = "";
    syncPenDeleteMatch();
    els.penDeleteInput.focus();
  });
  els.penDeleteCancelBtn.addEventListener("click", resetPenDeleteForm);
  els.penDeleteInput.addEventListener("input", () => {
    const val = els.penDeleteInput.value.trim();
    if ([...val].length > 63) {
      els.penDeleteError.textContent =
        "Pen name confirmation is too long (max 63 characters). Type " +
        (state.penDeleteTarget || "the pen name") +
        " to confirm.";
      els.penDeleteError.hidden = false;
    } else {
      els.penDeleteError.hidden = true;
    }
    syncPenDeleteMatch();
  });
  els.penDeleteForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    const target = state.penDeleteTarget;
    if (!target) return;
    els.penDeleteError.hidden = true;
    const val = els.penDeleteInput.value.trim();
    if ([...val].length > 63 || val.toLowerCase() !== target.toLowerCase()) {
      els.penDeleteError.textContent = "Type " + target + " to confirm.";
      els.penDeleteError.hidden = false;
      syncPenDeleteMatch();
      return;
    }
    els.penDeleteSubmitBtn.disabled = true;
    els.penDeleteSubmitBtn.textContent = "Preparing…";
    try {
      const res = await apiPost(penAPI("/pen/delete"), { confirm: val });
      const safeUrl = safeHttpsURL(res && res.url);
      if (safeUrl) {
        window.location.assign(safeUrl);
        return;
      }
      throw new Error("Delete confirmation link was not returned.");
    } catch (err) {
      els.penDeleteError.textContent = err.message;
      els.penDeleteError.hidden = false;
      els.penDeleteSubmitBtn.textContent = "Continue to delete";
      syncPenDeleteMatch();
    }
  });

  // Server detail view events
  els.machineBackBtn.addEventListener("click", closeMachineDetail);
  els.machineRefreshBtn.addEventListener("click", loadMachineOverview);
  els.machineFilterKnown.addEventListener("click", () => {
    state.machineAppsFilter = "known";
    if (state.machineOverview) renderMachineApps(state.machineOverview);
    else syncMachineAppsFilterPills(0, 0);
  });
  els.machineFilterAll.addEventListener("click", () => {
    state.machineAppsFilter = "all";
    if (state.machineOverview) renderMachineApps(state.machineOverview);
    else syncMachineAppsFilterPills(0, 0);
  });
  els.machineShareFolderBtn.addEventListener("click", openFolderModal);
  els.machineSharePortBtn.addEventListener("click", () => openPortModal({}));

  els.machineRenameBtn.addEventListener("click", () => {
    if (!state.activeMachine) return;
    const opening = els.machineRenameForm.hidden;
    els.machineRenameForm.hidden = !opening;
    if (opening) {
      els.machineRenameInput.value = state.activeMachine.displayName || "";
      els.machineRenameInput.focus();
      els.machineRenameInput.select();
    }
  });
  els.machineRenameCancel.addEventListener("click", () => {
    els.machineRenameForm.hidden = true;
  });
  els.machineRenameForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeMachine || !state.activeMachine.shortName) return;
    const newName = els.machineRenameInput.value.trim();
    if (!newName) return;
    els.machineRenameSave.disabled = true;
    els.machineRenameSave.textContent = "Saving…";
    try {
      const renameZone = state.activeMachine.primaryZone || state.activeZone;
      await apiPost("/api/pens/" + encodeURIComponent(renameZone) + "/rename-site", {
        short_name: state.activeMachine.shortName,
        note: newName,
      });
      state.activeMachine.displayName = newName;
      els.machineDetailName.textContent = newName;
      els.machineRenameForm.hidden = true;
      showToast("Renamed server to " + newName + ".");
      loadMyServers(true);
    } catch (err) {
      showToast("Could not rename server: " + err.message, { isError: true });
    } finally {
      els.machineRenameSave.disabled = false;
      els.machineRenameSave.textContent = "Save name";
    }
  });

  // --- Shared Machine Share Submission + HTTP 409 Dangerous Target Confirmation ---

  function setDangerConfirmBusy(busy) {
    state.dangerShareInFlight = busy;
    const isPortShare = Boolean(state.pendingDangerShare && state.pendingDangerShare.isPortShare);
    setShareStatusBusy(
      els.dangerConfirmStatus,
      els.dangerConfirmStatusText,
      busy,
      isPortShare ? GAME_SHARE_PROGRESS_MSG : SHARE_PROGRESS_MSG
    );
    els.dangerConfirmCancel.disabled = busy;
    els.dangerConfirmClose.disabled = busy;
    setSubmitButtonBusy(els.dangerConfirmSubmit, busy, "Share anyway", "Sharing…");
    els.dangerConfirmSubmit.disabled = busy;
  }

  function openDangerConfirmModal(pending) {
    state.pendingDangerShare = pending;
    els.dangerConfirmReason.textContent =
      pending.reason || "This local service exposes sensitive controls on that server.";
    if (els.dangerConfirmHint) {
      const targetSubPen = pending && pending.payload && pending.payload.subpen
        ? String(pending.payload.subpen).trim().toLowerCase()
        : "";
      const targetZone = (pending && pending.payload && (pending.payload.target_zone || pending.payload.primary_zone)) || state.activeZone;
      const scopeName = targetSubPen || shortPenLabel(targetZone) || "this pen";
      els.dangerConfirmHint.textContent =
        "Only continue if you trust everyone in " + scopeName + " with access to this service.";
    }
    els.dangerConfirmError.hidden = true;
    setDangerConfirmBusy(false);
    els.dangerConfirmModal.hidden = false;
  }

  function closeDangerConfirmModal() {
    setDangerConfirmBusy(false);
    els.dangerConfirmModal.hidden = true;
    state.pendingDangerShare = null;
  }

  async function executeMachineShare(payload, kind, nameForFallback, onSuccess, onError) {
    try {
      const res = await apiPost("/api/servers/share", payload);
      closeDangerConfirmModal();
      if (onSuccess) onSuccess();
      const targetZone = payload.target_zone || payload.primary_zone || getPenInfo().zone;
      const fallbackPrefix = payload.subpen ? nameForFallback + "." + payload.subpen : nameForFallback;
      const candidateFQDN = (res && res.fqdn) || (fallbackPrefix && targetZone ? fallbackPrefix + "." + targetZone : "");
      const safeURL = safePenSiteURL(candidateFQDN, targetZone);
      const label = kind === "folder" ? "Folder" : "App";
      if (res && res.attest_warning) {
        showToast(label + " shared, but needs site approval: " + res.attest_warning, {
          isError: true,
          durationMs: 9000,
        });
      } else if (safeURL) {
        showToast(label + " is now shared! ", {
          linkText: "Open " + safeURL + " ↗",
          linkUrl: safeURL,
          durationMs: 9000,
        });
      } else {
        showToast(label + " is now shared!");
      }
      await loadMachineOverview();
      loadMyServers(true);
    } catch (err) {
      if (
        err.status === 409 &&
        err.data &&
        err.data.code === "dangerous_target_confirmation_required" &&
        err.data.confirm_token
      ) {
        if (onError) onError(null);
        openDangerConfirmModal({
          payload: payload,
          kind: kind,
          nameForFallback: nameForFallback,
          confirmToken: err.data.confirm_token,
          reason: err.data.reason || err.message,
          onSuccess: onSuccess,
          onError: onError,
        });
        return;
      }
      if (onError) onError(err.message);
    }
  }

  async function executeMachinePortShare(payload, onSuccess, onError) {
    try {
      const res = await apiPost("/api/servers/port-share", payload);
      closeDangerConfirmModal();
      if (onSuccess) onSuccess();
      const shareName = (res && res.name) || payload.name || "port share";
      if (res && res.attest_warning) {
        showToast("Shared " + shareName + ", but needs Pen Lock approval: " + res.attest_warning, {
          isError: true,
          durationMs: 9000,
        });
      } else if (res && res.needs_pen_lock_approval) {
        showToast("Shared " + shareName + " — approve it from Overview before playing.", {
          durationMs: 9000,
        });
      } else {
        showToast("Shared " + shareName + " (" + formatProtoBadge(payload.proto, payload.ports) + ")!");
      }
      await loadMachineOverview();
      loadMyServers(true);
    } catch (err) {
      if (err.status === 409 && err.data && err.data.code === "port_confirmation_required") {
        if (onError) onError(null);
        openDangerConfirmModal({
          isPortShare: true,
          payload: payload,
          reason: err.data.reason || err.data.error || err.message,
          onSuccess: onSuccess,
          onError: onError,
        });
        return;
      }
      if (onError) onError(err.message);
    }
  }

  els.dangerConfirmClose.addEventListener("click", closeDangerConfirmModal);
  els.dangerConfirmCancel.addEventListener("click", closeDangerConfirmModal);
  els.dangerConfirmSubmit.addEventListener("click", async () => {
    const p = state.pendingDangerShare;
    if (!p || state.dangerShareInFlight) return;
    els.dangerConfirmError.hidden = true;
    setDangerConfirmBusy(true);
    if (p.isPortShare) {
      const confirmedPayload = Object.assign({}, p.payload, {
        confirm_port: true,
      });
      await executeMachinePortShare(
        confirmedPayload,
        p.onSuccess,
        (errMsg) => {
          if (errMsg) {
            els.dangerConfirmError.textContent = errMsg;
            els.dangerConfirmError.hidden = false;
          }
          setDangerConfirmBusy(false);
        }
      );
      return;
    }
    const confirmedPayload = Object.assign({}, p.payload, {
      confirm_dangerous_target: p.confirmToken,
    });
    await executeMachineShare(
      confirmedPayload,
      p.kind,
      p.nameForFallback,
      p.onSuccess,
      (errMsg) => {
        if (errMsg) {
          els.dangerConfirmError.textContent = errMsg;
          els.dangerConfirmError.hidden = false;
        }
        setDangerConfirmBusy(false);
      }
    );
  });

  // Folder share modal events
  els.folderModalClose.addEventListener("click", closeFolderModal);
  els.folderCancelBtn.addEventListener("click", closeFolderModal);
  els.folderUpBtn.addEventListener("click", () => {
    if (!state.folderShareInFlight && state.folderParent) browseMachineFolder(state.folderParent);
  });
  els.folderGoBtn.addEventListener("click", () => {
    if (!state.folderShareInFlight) browseMachineFolder(els.folderPathInput.value);
  });
  els.folderPathInput.addEventListener("keydown", (e) => {
    if (e.key === "Enter") {
      e.preventDefault();
      if (!state.folderShareInFlight) browseMachineFolder(els.folderPathInput.value);
    }
  });
  els.folderPathInput.addEventListener("input", () => {
    updateFolderSubmitEnabled();
    if (!state.folderNameDirty) {
      els.folderSiteName.value = isBareHomeRootPath(els.folderPathInput.value)
        ? ""
        : suggestSiteNameFromPath(els.folderPathInput.value);
      updateFolderPreview();
    }
  });
  if (els.shareFolderPen) {
    els.shareFolderPen.addEventListener("change", updateFolderPreview);
  }
  els.folderSiteName.addEventListener("input", () => {
    state.folderNameDirty = els.folderSiteName.value.trim() !== "";
    updateFolderPreview();
  });
  els.folderShareForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeMachine || state.folderShareInFlight) return;
    const target = els.folderPathInput.value;
    const name = els.folderSiteName.value.trim().toLowerCase();
    const note = els.folderSiteNote.value.trim();
    if (!target || !target.trim() || isBareHomeRootPath(target)) {
      els.folderShareError.textContent = "Please choose a subfolder inside your home folder to share.";
      els.folderShareError.hidden = false;
      return;
    }
    if (!name) {
      els.folderShareError.textContent = "Please enter a site name.";
      els.folderShareError.hidden = false;
      return;
    }
    const targetPen = getSelectedSharePen(els.shareFolderPen);
    els.folderShareError.hidden = true;
    setFolderModalBusy(true);
    const folderPayload = {
      primary_zone: state.activeMachine.primaryZone,
      console_fqdn: state.activeMachine.consoleFQDN,
      target_zone: targetPen.zone,
      target_node_pubkey_hex: targetPen.node_pubkey_hex || "",
      kind: "folder",
      target_type: "folder",
      name: name,
      target: target,
      note: note,
      private: false,
      pen_only: false,
    };
    if (targetPen.subpen) folderPayload.subpen = targetPen.subpen;
    await executeMachineShare(
      folderPayload,
      "folder",
      name,
      closeFolderModal,
      (errMsg) => {
        if (errMsg) {
          els.folderShareError.textContent = errMsg;
          els.folderShareError.hidden = false;
        }
        setFolderModalBusy(false);
      }
    );
  });

  // Port share modal events
  els.portModalClose.addEventListener("click", closePortModal);
  els.portCancelBtn.addEventListener("click", closePortModal);
  if (els.portModeWeb) {
    els.portModeWeb.addEventListener("click", () => {
      if (!state.portShareInFlight) setPortModalMode("web");
    });
  }
  if (els.portModeGame) {
    els.portModeGame.addEventListener("click", () => {
      if (!state.portShareInFlight) setPortModalMode("game");
    });
  }
  if (els.portGameProto) {
    els.portGameProto.addEventListener("change", () => {
      syncPortGameFragmentedVisibility();
      updatePortPreview();
    });
  }
  if (els.portGamePorts) {
    els.portGamePorts.addEventListener("input", updatePortPreview);
  }
  if (els.sharePortPen) {
    els.sharePortPen.addEventListener("change", updatePortPreview);
  }
  els.portSiteName.addEventListener("input", () => {
    state.portNameDirty = els.portSiteName.value.trim() !== "";
    updatePortPreview();
  });
  els.portShareForm.addEventListener("submit", async (e) => {
    e.preventDefault();
    if (!state.activeMachine || state.portShareInFlight) return;
    const name = els.portSiteName.value.trim().toLowerCase();
    const note = els.portSiteNote.value.trim();
    const targetPen = getSelectedSharePen(els.sharePortPen);

    if (state.portModalMode === "game") {
      const nameErr = validatePortShareNameClient(name);
      if (nameErr) {
        els.portShareError.textContent = nameErr;
        els.portShareError.hidden = false;
        return;
      }
      const proto = String((els.portGameProto && els.portGameProto.value) || "udp").trim().toLowerCase();
      if (!VALID_PORT_SHARE_PROTOS.has(proto)) {
        els.portShareError.textContent = "Choose a valid protocol (TCP, UDP, or TCP + UDP).";
        els.portShareError.hidden = false;
        return;
      }
      const parsed = parseGamePortsInput(els.portGamePorts ? els.portGamePorts.value : "");
      if (parsed.error) {
        els.portShareError.textContent = parsed.error;
        els.portShareError.hidden = false;
        return;
      }
      els.portShareError.hidden = true;
      setPortModalBusy(true);
      const gamePayload = {
        primary_zone: state.activeMachine.primaryZone,
        console_fqdn: state.activeMachine.consoleFQDN,
        target_zone: state.activeMachine.primaryZone,
        name: name,
        proto: proto,
        ports: parsed.ports,
        note: note,
        allow_fragmented_udp: proto !== "tcp" && Boolean(els.portGameFragmented && els.portGameFragmented.checked),
      };
      if (targetPen.subpen) gamePayload.subpen = targetPen.subpen;
      await executeMachinePortShare(
        gamePayload,
        closePortModal,
        (errMsg) => {
          if (errMsg) {
            els.portShareError.textContent = errMsg;
            els.portShareError.hidden = false;
          }
          setPortModalBusy(false);
        }
      );
      return;
    }

    const target = els.portTargetInput.value.trim();
    if (!target || !name) {
      els.portShareError.textContent = "Enter both a port/address and a site name.";
      els.portShareError.hidden = false;
      return;
    }
    els.portShareError.hidden = true;
    setPortModalBusy(true);
    const portPayload = {
      primary_zone: state.activeMachine.primaryZone,
      console_fqdn: state.activeMachine.consoleFQDN,
      target_zone: targetPen.zone,
      target_node_pubkey_hex: targetPen.node_pubkey_hex || "",
      kind: "port",
      target_type: "port",
      name: name,
      target: target,
      note: note,
      private: false,
      pen_only: false,
    };
    if (targetPen.subpen) portPayload.subpen = targetPen.subpen;
    await executeMachineShare(
      portPayload,
      "port",
      name,
      closePortModal,
      (errMsg) => {
        if (errMsg) {
          els.portShareError.textContent = errMsg;
          els.portShareError.hidden = false;
        }
        setPortModalBusy(false);
      }
    );
  });

  // --- Sub-Pen View & Create Sub-Pen Modal Events ---

  if (els.sidebarSubpenNewBtn) {
    els.sidebarSubpenNewBtn.addEventListener("click", openCreateSubPenModal);
  }
  if (els.sidebarSubpenHint) {
    els.sidebarSubpenHint.addEventListener("click", openCreateSubPenModal);
  }
  if (els.homeSubpenNewBtn) {
    els.homeSubpenNewBtn.addEventListener("click", openCreateSubPenModal);
  }

  if (els.subpenBreadcrumbPen) {
    els.subpenBreadcrumbPen.addEventListener("click", () => setActiveView("home"));
  }
  if (els.subpenShareBtn) {
    els.subpenShareBtn.addEventListener("click", () => {
      if (state.activeSubPenSlug) openServerForSubPen(state.activeSubPenSlug);
    });
  }
  if (els.subpenEditToggleBtn) {
    els.subpenEditToggleBtn.addEventListener("click", () => {
      const sp = findSubPen(state.activeSubPenSlug);
      if (!sp || !canEditSubPenDetails(sp)) return;
      state.subpenEditOpen = !state.subpenEditOpen;
      if (state.subpenEditOpen) {
        if (els.subpenEditName) els.subpenEditName.value = sp.rawDisplayName || sp.displayName;
        if (els.subpenEditDesc) els.subpenEditDesc.value = sp.description || "";
        if (els.subpenEditError) els.subpenEditError.hidden = true;
      }
      renderSubPenView();
      if (state.subpenEditOpen && els.subpenEditName) {
        els.subpenEditName.focus();
      }
    });
  }
  if (els.subpenEditCancelBtn) {
    els.subpenEditCancelBtn.addEventListener("click", () => {
      state.subpenEditOpen = false;
      if (els.subpenEditError) els.subpenEditError.hidden = true;
      renderSubPenView();
    });
  }
  if (els.subpenEditForm) {
    els.subpenEditForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const sp = findSubPen(state.activeSubPenSlug);
      if (!sp) return;
      const displayName = els.subpenEditName ? els.subpenEditName.value.trim() : "";
      const description = els.subpenEditDesc ? els.subpenEditDesc.value.trim() : "";
      if (els.subpenEditError) els.subpenEditError.hidden = true;
      if (els.subpenEditSaveBtn) {
        els.subpenEditSaveBtn.disabled = true;
        els.subpenEditSaveBtn.textContent = "Saving…";
      }
      try {
        const res = await apiPost(penAPI("/subpens/update"), {
          slug: sp.slug,
          display_name: displayName,
          description: description,
        });
        state.subpenEditOpen = false;
        showSubPenActionToast("Updated " + sp.slug + ".", res);
        await refreshCurrentPen(true);
        loadMyServers(true);
      } catch (err) {
        if (els.subpenEditError) {
          els.subpenEditError.textContent = err.message;
          els.subpenEditError.hidden = false;
        }
      } finally {
        if (els.subpenEditSaveBtn) {
          els.subpenEditSaveBtn.disabled = false;
          els.subpenEditSaveBtn.textContent = "Save details";
        }
      }
    });
  }
  if (els.subpenJoinBtn) {
    els.subpenJoinBtn.addEventListener("click", async () => {
      const sp = findSubPen(state.activeSubPenSlug);
      const me = getMeInfo();
      if (!sp || !me.handle) return;
      await addSubPenMemberAction(
        sp.slug,
        me.handle,
        "admin",
        els.subpenJoinBtn,
        "You joined " + sp.slug + " — its shares are now accessible from your devices."
      );
    });
  }
  if (els.subpenLeaveBtn) {
    els.subpenLeaveBtn.addEventListener("click", async () => {
      const sp = findSubPen(state.activeSubPenSlug);
      const me = getMeInfo();
      if (!sp || !me.handle) return;
      if (!pressTwice("leave-sp:" + sp.slug, els.subpenLeaveBtn, "Click again to leave")) {
        return;
      }
      await removeSubPenMemberAction(sp.slug, me.handle, true, els.subpenLeaveBtn);
    });
  }
  if (els.subpenMemberSearch) {
    els.subpenMemberSearch.addEventListener("input", () => {
      state.subpenMemberSearch = els.subpenMemberSearch.value;
      const sp = findSubPen(state.activeSubPenSlug);
      if (sp) renderSubPenAddPicker(sp);
    });
  }

  // Sub-pen Danger Zone delete events
  if (els.subpenDeleteOpenBtn) {
    els.subpenDeleteOpenBtn.addEventListener("click", () => {
      if (!canCreateOrDeleteSubPen()) return;
      const sp = findSubPen(state.activeSubPenSlug);
      const ov = state.overview || {};
      const penZone = (getPenInfo() || {}).zone || "";
      const liveSitesCount = sp
        ? (Array.isArray(ov.sites) ? ov.sites : [])
            .map((s) => normalizeSite(s, penZone))
            .filter((s) => s.subpen === sp.slug).length
        : 0;
      state.subpenDeleteShownShareCount = sp ? Math.max(sp.shareCount, liveSitesCount) : 0;
      state.subpenDeleteOpen = true;
      if (els.subpenDeleteOpenRow) els.subpenDeleteOpenRow.hidden = true;
      if (els.subpenDeleteForm) els.subpenDeleteForm.hidden = false;
      if (els.subpenDeleteError) els.subpenDeleteError.hidden = true;
      if (els.subpenDeleteInput) {
        els.subpenDeleteInput.value = "";
        els.subpenDeleteInput.focus();
      }
      syncSubPenDeleteMatch();
    });
  }
  if (els.subpenDeleteCancelBtn) {
    els.subpenDeleteCancelBtn.addEventListener("click", resetSubPenDeleteForm);
  }
  if (els.subpenDeleteInput) {
    els.subpenDeleteInput.addEventListener("input", () => {
      if (els.subpenDeleteError) els.subpenDeleteError.hidden = true;
      syncSubPenDeleteMatch();
    });
  }
  if (els.subpenDeleteForm) {
    els.subpenDeleteForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      const sp = findSubPen(state.activeSubPenSlug);
      const target = state.subpenDeleteTarget;
      if (!sp || !target) return;
      const val = els.subpenDeleteInput ? els.subpenDeleteInput.value.trim().toLowerCase() : "";
      if (val !== target) {
        if (els.subpenDeleteError) {
          els.subpenDeleteError.textContent = "Type " + target + " to confirm.";
          els.subpenDeleteError.hidden = false;
        }
        syncSubPenDeleteMatch();
        return;
      }
      if (els.subpenDeleteError) els.subpenDeleteError.hidden = true;
      if (els.subpenDeleteSubmitBtn) {
        els.subpenDeleteSubmitBtn.disabled = true;
        els.subpenDeleteSubmitBtn.textContent = "Deleting…";
      }
      const shouldForce = state.subpenDeleteForce || (state.subpenDeleteShownShareCount > 0 && sp.shareCount > 0);
      try {
        const res = await apiPost(penAPI("/subpens/delete"), {
          slug: sp.slug,
          force: shouldForce,
        });
        const deletedSlug = sp.slug;
        resetSubPenDeleteForm();
        state.activeSubPenSlug = "";
        state.subpenFeedback = null;
        state.subpenPendingForceRemove = null;
        showSubPenActionToast("Deleted sub-pen " + deletedSlug + ".", res);
        setActiveView("home");
        await refreshCurrentPen(true);
        loadMyServers(true);
      } catch (err) {
        if (err.status === 409 && err.data && err.data.code === "subpen_has_shares") {
          state.subpenDeleteForce = true;
          const activeList = Array.isArray(err.data.active_shares) ? err.data.active_shares : [];
          if (els.subpenDeleteError) {
            els.subpenDeleteError.textContent =
              (activeList.length
                ? "Active shares will stop immediately: " + activeList.join(", ") + ". "
                : "This sub-pen has active shares. ") + "Click Delete & stop shares to confirm.";
            els.subpenDeleteError.hidden = false;
          }
          if (els.subpenDeleteSubmitBtn) {
            els.subpenDeleteSubmitBtn.textContent = "Delete & stop shares";
          }
          syncSubPenDeleteMatch();
          return;
        }
        if (els.subpenDeleteError) {
          els.subpenDeleteError.textContent = err.message;
          els.subpenDeleteError.hidden = false;
        }
        if (els.subpenDeleteSubmitBtn) {
          els.subpenDeleteSubmitBtn.textContent = shouldForce ? "Delete & stop shares" : "Delete " + sp.slug;
        }
        syncSubPenDeleteMatch();
      }
    });
  }

  // Create Sub-Pen Modal events
  if (els.createSubpenClose) {
    els.createSubpenClose.addEventListener("click", closeCreateSubPenModal);
  }
  if (els.createSubpenCancel) {
    els.createSubpenCancel.addEventListener("click", closeCreateSubPenModal);
  }
  if (els.createSubpenName) {
    els.createSubpenName.addEventListener("input", () => {
      if (!state.createSubPenSlugDirty && els.createSubpenSlug) {
        els.createSubpenSlug.value = suggestSubPenSlug(els.createSubpenName.value);
        updateCreateSubPenUrlPreview();
      }
    });
  }
  if (els.createSubpenSlug) {
    els.createSubpenSlug.addEventListener("input", () => {
      state.createSubPenSlugDirty = els.createSubpenSlug.value.trim() !== "";
      updateCreateSubPenUrlPreview();
    });
  }
  if (els.createSubpenMemberFilter) {
    els.createSubpenMemberFilter.addEventListener("input", () => {
      state.createSubPenMemberFilter = els.createSubpenMemberFilter.value;
      renderCreateSubPenMembersPicker();
    });
  }
  if (els.createSubpenForm) {
    els.createSubpenForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (state.createSubPenInFlight) return;
      const slug = els.createSubpenSlug ? els.createSubpenSlug.value.trim().toLowerCase() : "";
      const displayName = els.createSubpenName ? els.createSubpenName.value.trim() : "";
      const description = els.createSubpenDesc ? els.createSubpenDesc.value.trim() : "";
      const slugErr = validateSubPenSlugClient(slug);
      if (slugErr) {
        if (els.createSubpenError) {
          els.createSubpenError.textContent = slugErr;
          els.createSubpenError.hidden = false;
        }
        return;
      }
      if (els.createSubpenError) els.createSubpenError.hidden = true;
      setCreateSubPenBusy(true);
      try {
        const payload = { slug: slug };
        if (displayName) payload.display_name = displayName;
        if (description) payload.description = description;
        const memberHandles = Array.from(state.createSubPenSelectedMembers);
        if (memberHandles.length > 0) payload.member_handles = memberHandles;

        const res = await apiPost(penAPI("/subpens/create"), payload);
        const createdSlug = (res && res.subpen && res.subpen.slug) || slug;
        closeCreateSubPenModal();
        await refreshCurrentPen(true);
        loadMyServers(true);
        openSubPenView(createdSlug);
        showSubPenActionToast("Created sub-pen " + createdSlug + ".", res);
      } catch (err) {
        if (els.createSubpenError) {
          els.createSubpenError.textContent = err.message;
          els.createSubpenError.hidden = false;
        }
        setCreateSubPenBusy(false);
      }
    });
  }

  const CONFIRMATION_REQUIRED_PORT_LABELS = {
    1080: "SOCKS proxy",
    3128: "HTTP proxy",
    8118: "Privoxy",
    11434: "Ollama",
    25575: "Minecraft RCON",
  };

  function normalizeSASInputClient(raw) {
    let s = String(raw || "").trim();
    if (s.length === 7 && s[3] === "-") {
      s = s.slice(0, 3) + s.slice(4);
    }
    if (!/^[0-9]{6}$/.test(s)) return "";
    return s.slice(0, 3) + "-" + s.slice(3);
  }

  function findConfirmationPorts(ports) {
    const out = [];
    for (const p of Array.isArray(ports) ? ports : []) {
      const label = CONFIRMATION_REQUIRED_PORT_LABELS[Number(p)];
      if (label) out.push(String(p) + " (" + label + ")");
    }
    return out;
  }

  function setApprovePortShareBusy(busy) {
    state.approvePortShareInFlight = busy;
    if (els.approvePSCancel) els.approvePSCancel.disabled = busy;
    if (els.approvePSModalClose) els.approvePSModalClose.disabled = busy;
    if (els.approvePSSubmit) {
      setSubmitButtonBusy(els.approvePSSubmit, busy, "Approve port share", "Approving…");
      els.approvePSSubmit.disabled = busy;
    }
  }

  function openApprovePortShareModal(ps) {
    if (!els.approvePortShareModal || !ps) return;
    state.pendingApprovePortShare = ps;
    if (els.approvePSName) els.approvePSName.textContent = ps.name;
    if (els.approvePSScope) {
      els.approvePSScope.textContent = ps.subpen ? (ps.subpenName ? ps.subpenName + " (" + ps.subpen + ")" : ps.subpen) : "Pen";
    }
    if (els.approvePSTarget) els.approvePSTarget.textContent = formatProtoBadge(ps.proto, ps.ports);
    if (els.approvePSServer) {
      els.approvePSServer.textContent = ps.deviceName || (ps.nodePubKeyHex ? ps.nodePubKeyHex.slice(0, 12) + "…" : "Unknown server");
    }
    if (els.approvePSSASInput) els.approvePSSASInput.value = "";

    const sensitive = findConfirmationPorts(ps.ports);
    if (els.approvePSConfirmPortWrap) {
      els.approvePSConfirmPortWrap.hidden = sensitive.length === 0;
    }
    if (els.approvePSConfirmPortReason && sensitive.length > 0) {
      els.approvePSConfirmPortReason.textContent =
        "Sensitive port requires explicit confirmation: " + sensitive.join(", ") + ".";
    }
    if (els.approvePSConfirmPort) els.approvePSConfirmPort.checked = false;
    if (els.approvePSRebindWrap) els.approvePSRebindWrap.hidden = true;
    if (els.approvePSRebind) els.approvePSRebind.checked = false;
    if (els.approvePSError) {
      els.approvePSError.textContent = "";
      els.approvePSError.hidden = true;
    }
    setApprovePortShareBusy(false);
    els.approvePortShareModal.hidden = false;
    if (els.approvePSSASInput) els.approvePSSASInput.focus();
  }

  function closeApprovePortShareModal() {
    setApprovePortShareBusy(false);
    if (els.approvePSSASInput) els.approvePSSASInput.value = "";
    if (els.approvePortShareModal) els.approvePortShareModal.hidden = true;
    state.pendingApprovePortShare = null;
  }

  if (els.approvePortShareModal) {
    els.approvePortShareModal.hidden = true;
  }
  if (els.approvePSModalClose) {
    els.approvePSModalClose.addEventListener("click", () => {
      if (!state.approvePortShareInFlight) closeApprovePortShareModal();
    });
  }
  if (els.approvePSCancel) {
    els.approvePSCancel.addEventListener("click", () => {
      if (!state.approvePortShareInFlight) closeApprovePortShareModal();
    });
  }
  if (els.approvePortShareForm) {
    els.approvePortShareForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (state.approvePortShareInFlight || !state.pendingApprovePortShare) return;
      const ps = state.pendingApprovePortShare;
      const showApproveErr = (msg) => {
        if (els.approvePSError) {
          els.approvePSError.textContent = msg;
          els.approvePSError.hidden = false;
        }
      };
      if (els.approvePSError) els.approvePSError.hidden = true;

      const enteredSAS = normalizeSASInputClient(els.approvePSSASInput ? els.approvePSSASInput.value : "");
      if (!enteredSAS) {
        showApproveErr("Enter the 6-digit verification code shown on the server terminal (for example: 123-456).");
        return;
      }
      const sensitive = findConfirmationPorts(ps.ports);
      const confirmPortChecked = Boolean(els.approvePSConfirmPort && els.approvePSConfirmPort.checked);
      if (sensitive.length > 0 && !confirmPortChecked) {
        if (els.approvePSConfirmPortWrap) els.approvePSConfirmPortWrap.hidden = false;
        showApproveErr("Confirm the sensitive port warning before approving.");
        return;
      }
      const rebindChecked = Boolean(els.approvePSRebind && els.approvePSRebind.checked);

      setApprovePortShareBusy(true);
      try {
        const payload = {
          name: ps.name,
          subpen: ps.subpen,
          proto: ps.proto,
          ports: ps.ports,
          node_pubkey_hex: ps.nodePubKeyHex,
          verified_port_share_sas: enteredSAS,
        };
        if (confirmPortChecked) payload.confirm_port = true;
        if (rebindChecked) payload.rebind = true;
        await apiPost(penAPI("/approve-port-share"), payload);
        closeApprovePortShareModal();
        showToast("Approved " + ps.name + ".");
        await refreshCurrentPen(true);
      } catch (err) {
        const errCode = (err && err.data && err.data.code) || "";
        if (errCode === "port_confirmation_required" && els.approvePSConfirmPortWrap) {
          els.approvePSConfirmPortWrap.hidden = false;
        }
        if (errCode === "port_share_binding_conflict" && els.approvePSRebindWrap) {
          els.approvePSRebindWrap.hidden = false;
        }
        showApproveErr(err.message || "Could not approve port share.");
        setApprovePortShareBusy(false);
      }
    });
  }

  function resolveSiteServerLabel(site) {
    if (site && site.serverName) return site.serverName;
    const rawTarget = String((site && site.serverTarget) || "").trim();
    const normHex = rawTarget.toLowerCase().replace(/^nodekey:/, "");
    const machinesRaw = state.overview && Array.isArray(state.overview.machines) ? state.overview.machines : [];
    for (const rawM of machinesRaw) {
      if (!rawM || typeof rawM !== "object") continue;
      const m = normalizeMachine(rawM, state.activeZone);
      const mTargetHex = String(m.serverTarget || "").trim().toLowerCase().replace(/^nodekey:/, "");
      if (
        (normHex && (m.nodePubKeyHex === normHex || mTargetHex === normHex)) ||
        (rawTarget && (m.hostname === rawTarget || m.displayName === rawTarget || m.serverTarget === rawTarget))
      ) {
        return m.displayName || m.hostname || m.shortName || rawTarget;
      }
    }
    if (PUBKEY_HEX64_RE.test(normHex)) {
      return normHex.slice(0, 12) + "…";
    }
    return rawTarget || "Unknown server";
  }

  function setApproveSiteBusy(busy) {
    state.approveSiteInFlight = busy;
    if (els.approveSiteCancel) els.approveSiteCancel.disabled = busy;
    if (els.approveSiteModalClose) els.approveSiteModalClose.disabled = busy;
    if (els.approveSiteSubmit) {
      setSubmitButtonBusy(els.approveSiteSubmit, busy, "Approve site", "Approving…");
      els.approveSiteSubmit.disabled = busy;
    }
  }

  function openApproveSiteModal(site) {
    if (!els.approveSiteModal || !site) return;
    state.pendingApproveSite = site;
    if (els.approveSiteFQDN) els.approveSiteFQDN.textContent = site.fqdn || "";
    if (els.approveSiteServer) els.approveSiteServer.textContent = resolveSiteServerLabel(site);
    if (els.approveSiteSASInput) els.approveSiteSASInput.value = "";
    if (els.approveSiteError) {
      els.approveSiteError.textContent = "";
      els.approveSiteError.hidden = true;
    }
    setApproveSiteBusy(false);
    els.approveSiteModal.hidden = false;
    if (els.approveSiteSASInput) els.approveSiteSASInput.focus();
  }

  function closeApproveSiteModal() {
    setApproveSiteBusy(false);
    if (els.approveSiteSASInput) els.approveSiteSASInput.value = "";
    if (els.approveSiteModal) els.approveSiteModal.hidden = true;
    state.pendingApproveSite = null;
  }

  if (els.approveSiteModal) {
    els.approveSiteModal.hidden = true;
  }
  if (els.approveSiteModalClose) {
    els.approveSiteModalClose.addEventListener("click", () => {
      if (!state.approveSiteInFlight) closeApproveSiteModal();
    });
  }
  if (els.approveSiteCancel) {
    els.approveSiteCancel.addEventListener("click", () => {
      if (!state.approveSiteInFlight) closeApproveSiteModal();
    });
  }
  if (els.approveSiteForm) {
    els.approveSiteForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (state.approveSiteInFlight || !state.pendingApproveSite) return;
      const target = state.pendingApproveSite;
      const showSiteApproveErr = (msg) => {
        if (els.approveSiteError) {
          els.approveSiteError.textContent = msg;
          els.approveSiteError.hidden = false;
        }
      };
      if (els.approveSiteError) els.approveSiteError.hidden = true;

      const enteredSAS = normalizeSASInputClient(els.approveSiteSASInput ? els.approveSiteSASInput.value : "");
      if (!enteredSAS) {
        showSiteApproveErr("Enter the 6-digit verification code shown on the server terminal (for example: 123-456).");
        return;
      }

      setApproveSiteBusy(true);
      try {
        await apiPost(penAPI("/approve-site"), {
          fqdn: target.fqdn,
          server_target: target.serverTarget,
          verified_site_sas: enteredSAS,
        });
        closeApproveSiteModal();
        showToast("Approved " + (target.label || target.fqdn) + ".");
        await refreshCurrentPen(true);
        if (target.reloadServers) {
          loadMyServers(true);
        }
      } catch (err) {
        showSiteApproveErr(err.message || "Could not approve site.");
        setApproveSiteBusy(false);
      }
    });
  }

  document.addEventListener("keydown", (e) => {
    if (e.key !== "Escape") return;
    if (state.pendingApproveSite) {
      if (!state.approveSiteInFlight) closeApproveSiteModal();
    } else if (state.pendingApprovePortShare) {
      if (!state.approvePortShareInFlight) closeApprovePortShareModal();
    } else if (!els.dangerConfirmModal.hidden) {
      if (!state.dangerShareInFlight) closeDangerConfirmModal();
    } else if (els.createSubpenModal && !els.createSubpenModal.hidden) {
      if (!state.createSubPenInFlight) closeCreateSubPenModal();
    } else if (!els.folderModal.hidden) {
      if (!state.folderShareInFlight) closeFolderModal();
    } else if (!els.portModal.hidden) {
      if (!state.portShareInFlight) closePortModal();
    }
  });

  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && !shouldPausePoll()) {
      refreshCurrentPen(true);
    }
  });

  // --- Bootstrap ---

  async function init() {
    try {
      if (isEmbeddedHTTPS()) {
        const stored = loadStoredSession();
        if (stored) {
          state.bearerToken = stored.bearer_token;
          state.csrfToken = stored.csrf_token;
        } else {
          await establishEmbeddedSession();
        }
      } else {
        const launchTok = extractHashLaunchToken();
        if (launchTok) {
          await exchangeLaunchToken(launchTok);
        } else {
          const stored = loadStoredSession();
          if (stored) {
            state.bearerToken = stored.bearer_token;
            state.csrfToken = stored.csrf_token;
          } else {
            showAuthError("Open this dashboard from 'hogman ui' to start a secure session.");
            return;
          }
        }
      }
      await loadPensAndOverview(false);
    } catch (err) {
      showAuthError(err.message);
    }
  }

  init();
})();
