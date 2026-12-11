package network.hogman.mobile.ui

import android.Manifest
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.net.VpnService
import android.os.Build
import android.os.Bundle
import android.provider.Settings
import android.view.WindowManager
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.BorderStroke
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import network.hogman.mobile.core.ApiResult
import network.hogman.mobile.core.DeviceKeyStore
import network.hogman.mobile.core.HogmanModels
import network.hogman.mobile.core.HogmanNative
import network.hogman.mobile.core.PenMeta
import network.hogman.mobile.vpn.HogmanVpnService
import network.hogman.mobile.vpn.TunnelStateStore

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            HogmanTheme {
                HogmanAppScreen()
            }
        }
    }
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
private fun HogmanAppScreen() {
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    val tunnelSnap by TunnelStateStore.state.collectAsState()

    var pens by remember { mutableStateOf<List<PenMeta>>(emptyList()) }
    var uiError by remember { mutableStateOf<String?>(null) }
    var pendingConnectZone by remember { mutableStateOf<String?>(null) }

    var showJoinDialog by remember { mutableStateOf(false) }
    var showQrScanner by remember { mutableStateOf(false) }
    var joinLinkText by remember { mutableStateOf("") }
    var leaveTarget by remember { mutableStateOf<PenMeta?>(null) }

    var penLockStatusZone by remember { mutableStateOf<String?>(null) }
    var penLockApproveZone by remember { mutableStateOf<String?>(null) }
    var penLockReviveZone by remember { mutableStateOf<String?>(null) }
    var penLockRemoveKeyTarget by remember { mutableStateOf<Pair<String, String>?>(null) }

    fun refreshPens() {
        scope.launch {
            val dataDir = DeviceKeyStore.dataDir(context)
            when (val res = withContext(Dispatchers.IO) { HogmanNative.listPens(dataDir) }) {
                is ApiResult.Ok -> pens = res.data
                is ApiResult.Err -> uiError = res.message
            }
        }
    }

    fun refreshTunnelStatus() {
        scope.launch {
            TunnelStateStore.updateStatus(withContext(Dispatchers.IO) { HogmanNative.status() })
        }
    }

    val notifPermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.RequestPermission(),
    ) { /* notification permission is optional; tunnel still runs */ }

    val vpnPermLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult(),
    ) { result ->
        val zone = pendingConnectZone
        pendingConnectZone = null
        if (result.resultCode == Activity.RESULT_OK && zone != null) {
            HogmanVpnService.connect(context, zone)
        } else if (zone != null) {
            uiError = "VPN permission is required to connect to $zone."
        }
    }

    fun requestConnect(zone: String) {
        uiError = null
        TunnelStateStore.setError(null)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            val granted = ContextCompat.checkSelfPermission(
                context,
                Manifest.permission.POST_NOTIFICATIONS,
            ) == PackageManager.PERMISSION_GRANTED
            if (!granted) {
                notifPermLauncher.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }
        val prep = VpnService.prepare(context)
        if (prep != null) {
            pendingConnectZone = zone
            vpnPermLauncher.launch(prep)
        } else {
            HogmanVpnService.connect(context, zone)
        }
    }

    LaunchedEffect(Unit) {
        TunnelStateStore.updateStatus(withContext(Dispatchers.IO) { HogmanNative.status() })
        refreshPens()
    }

    // Keep PenMeta badges (Pen Lock, Owner, earliest expiry) synced as the active tunnel updates.
    LaunchedEffect(
        tunnelSnap.status.state,
        tunnelSnap.status.penLock?.locked,
        tunnelSnap.status.penLock?.isOwnerSigner,
        tunnelSnap.status.penLock?.earliestExpiryUnix,
    ) {
        refreshPens()
    }

    // Protect secret join/invite tokens, Pen Lock dialogs, and live SAS codes
    // from Android screenshots and recents thumbnails.
    val activePenLock = tunnelSnap.status.penLock
    val showingTunnelSas = activePenLock != null && (
        activePenLock.state == "pending_approval" ||
            activePenLock.sasNumeric.isNotEmpty()
        )
    val protectSecrets = showJoinDialog ||
        showQrScanner ||
        leaveTarget != null ||
        penLockStatusZone != null ||
        penLockApproveZone != null ||
        penLockReviveZone != null ||
        penLockRemoveKeyTarget != null ||
        showingTunnelSas

    DisposableEffect(protectSecrets) {
        val win = (context as? Activity)?.window
        if (protectSecrets) {
            win?.addFlags(WindowManager.LayoutParams.FLAG_SECURE)
        }
        onDispose {
            if (protectSecrets) {
                win?.clearFlags(WindowManager.LayoutParams.FLAG_SECURE)
            }
        }
    }

    if (showQrScanner) {
        QrScannerScreen(
            onScanned = { text ->
                joinLinkText = text.trim()
                showQrScanner = false
                showJoinDialog = true
            },
            onCancel = {
                showQrScanner = false
                showJoinDialog = true
            },
        )
        return
    }

    Scaffold(
        containerColor = HogmanColors.Background,
        topBar = {
            TopAppBar(
                title = {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Text(
                            text = "HOGMAN",
                            fontWeight = FontWeight.Black,
                            color = HogmanColors.Ink,
                        )
                        Spacer(Modifier.width(8.dp))
                        Surface(
                            color = HogmanColors.Surface,
                            shape = RoundedCornerShape(4.dp),
                            border = BorderStroke(1.dp, HogmanColors.Border),
                        ) {
                            Text(
                                text = "MOBILE",
                                style = MaterialTheme.typography.labelSmall,
                                color = HogmanColors.Accent,
                                modifier = Modifier.padding(horizontal = 6.dp, vertical = 2.dp),
                            )
                        }
                    }
                },
                colors = TopAppBarDefaults.topAppBarColors(
                    containerColor = HogmanColors.Background,
                ),
                actions = {
                    TextButton(
                        onClick = {
                            joinLinkText = ""
                            showJoinDialog = true
                        },
                    ) {
                        Text("Join pen", color = HogmanColors.Accent)
                    }
                },
            )
        },
    ) { padding ->
        LazyColumn(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            item {
                ActiveTunnelCard(
                    status = tunnelSnap.status,
                    pens = pens,
                    lastErrorCode = tunnelSnap.lastErrorCode,
                    onConnect = { requestConnect(it) },
                    onDisconnect = { HogmanVpnService.disconnect(context) },
                    onOpenHome = { openHomeForZone(context, it) },
                    onOpenPenLock = { penLockStatusZone = it },
                    onOpenApprove = { penLockApproveZone = it },
                    onOpenRevive = { penLockReviveZone = it },
                )
            }

            if (tunnelSnap.privateDnsHostname != null) {
                item {
                    WarningBanner(
                        title = "Android Private DNS is pinned to ${tunnelSnap.privateDnsHostname}",
                        body = "Strict Private DNS bypasses Hogman's split resolver, so pen hostnames will not resolve. Switch Private DNS to Automatic or Off while using Hogman.",
                        actionLabel = "Open settings",
                        onAction = { openNetworkSettings(context) },
                    )
                }
            }

            if (tunnelSnap.lockdownActive) {
                item {
                    WarningBanner(
                        title = "\"Block connections without VPN\" is turned on",
                        body = "Hogman routes only pen addresses so your regular internet stays fast and private. Turn off \"Block connections without VPN\" in Android VPN settings to avoid blocking non-pen apps.",
                        actionLabel = "VPN settings",
                        onAction = { openVpnSettings(context) },
                    )
                }
            }

            val bannerErr = uiError ?: tunnelSnap.lastError
            if (!bannerErr.isNullOrBlank()) {
                item {
                    ErrorBanner(
                        message = bannerErr,
                        onDismiss = {
                            uiError = null
                            TunnelStateStore.setError(null)
                        },
                    )
                }
            }

            item {
                Row(
                    modifier = Modifier
                        .fillMaxWidth()
                        .padding(top = 6.dp),
                    horizontalArrangement = Arrangement.SpaceBetween,
                    verticalAlignment = Alignment.CenterVertically,
                ) {
                    Text(
                        text = "Enrolled pens",
                        style = MaterialTheme.typography.titleMedium,
                        color = HogmanColors.Ink,
                    )
                    Button(
                        onClick = {
                            joinLinkText = ""
                            showJoinDialog = true
                        },
                        colors = ButtonDefaults.buttonColors(
                            containerColor = HogmanColors.AccentHot,
                            contentColor = MaterialTheme.colorScheme.onPrimary,
                        ),
                    ) {
                        Text("Join a pen", fontWeight = FontWeight.Bold)
                    }
                }
            }

            if (pens.isEmpty()) {
                item {
                    Card(
                        colors = CardDefaults.cardColors(containerColor = HogmanColors.Surface),
                        border = BorderStroke(1.dp, HogmanColors.Border),
                        modifier = Modifier.fillMaxWidth(),
                    ) {
                        Column(
                            modifier = Modifier.padding(18.dp),
                            verticalArrangement = Arrangement.spacedBy(8.dp),
                        ) {
                            Text(
                                text = "No pens enrolled on this device yet.",
                                color = HogmanColors.Ink,
                                fontWeight = FontWeight.SemiBold,
                            )
                            Text(
                                text = "Scan a QR code from home.<pen> or paste a join link, pen/code, or Pen Lock token to join.",
                                color = HogmanColors.InkMuted,
                                style = MaterialTheme.typography.bodyMedium,
                            )
                        }
                    }
                }
            } else {
                items(pens, key = { it.zone }) { pen ->
                    val isThisPenActive = tunnelSnap.status.isActive && tunnelSnap.status.zone == pen.zone
                    val isThisPenConnected = tunnelSnap.status.state == "connected" && tunnelSnap.status.zone == pen.zone
                    PenRowCard(
                        pen = pen,
                        isActive = isThisPenActive,
                        isConnected = isThisPenConnected,
                        onConnect = { requestConnect(pen.zone) },
                        onDisconnect = { HogmanVpnService.disconnect(context) },
                        onOpenHome = { openHomeForZone(context, pen.zone) },
                        onOpenPenLock = { penLockStatusZone = pen.zone },
                        onLeave = { leaveTarget = pen },
                    )
                }
            }

            item { Spacer(Modifier.height(24.dp)) }
        }
    }

    if (showJoinDialog) {
        JoinPenDialog(
            initialLink = joinLinkText,
            enrolledPens = pens,
            onOpenScanner = {
                showJoinDialog = false
                showQrScanner = true
            },
            onDismiss = {
                showJoinDialog = false
                joinLinkText = ""
            },
            onJoined = { meta ->
                showJoinDialog = false
                joinLinkText = ""
                refreshPens()
                requestConnect(meta.zone)
            },
        )
    }

    leaveTarget?.let { target ->
        LeavePenDialog(
            pen = target,
            isConnectedToPen = tunnelSnap.status.state == "connected" && tunnelSnap.status.zone == target.zone,
            onDismiss = { leaveTarget = null },
            onComplete = { zone ->
                leaveTarget = null
                if (tunnelSnap.status.zone == zone) {
                    HogmanVpnService.disconnect(context)
                }
                refreshPens()
            },
        )
    }

    penLockStatusZone?.let { zone ->
        val isConnectedToZone = tunnelSnap.status.state == "connected" && tunnelSnap.status.zone == zone
        PenLockDialog(
            zone = zone,
            isConnectedToZone = isConnectedToZone,
            onDismiss = { penLockStatusZone = null },
            onOpenApprove = {
                penLockStatusZone = null
                penLockApproveZone = zone
            },
            onOpenRevive = {
                penLockStatusZone = null
                penLockReviveZone = zone
            },
            onOpenRemoveKey = { keyId ->
                penLockStatusZone = null
                penLockRemoveKeyTarget = zone to keyId
            },
            onStatusChanged = {
                refreshPens()
                refreshTunnelStatus()
            },
        )
    }

    penLockApproveZone?.let { zone ->
        PenLockApprovalDialog(
            zone = zone,
            onDismiss = { penLockApproveZone = null },
            onApproved = {
                refreshPens()
                refreshTunnelStatus()
            },
        )
    }

    penLockReviveZone?.let { zone ->
        val isConnectedToZone = tunnelSnap.status.state == "connected" && tunnelSnap.status.zone == zone
        val initialOwner = if (tunnelSnap.status.zone == zone && tunnelSnap.status.penLock != null) {
            tunnelSnap.status.penLock!!.isOwnerSigner
        } else {
            pens.firstOrNull { it.zone == zone }?.penLockIsOwner == true
        }
        PenLockReviveDialog(
            zone = zone,
            isConnectedToZone = isConnectedToZone,
            initialIsOwnerSigner = initialOwner,
            onDismiss = { penLockReviveZone = null },
            onRevived = {
                refreshPens()
                refreshTunnelStatus()
            },
        )
    }

    penLockRemoveKeyTarget?.let { (zone, keyId) ->
        PenLockRemoveKeyDialog(
            zone = zone,
            keyId = keyId,
            onDismiss = { penLockRemoveKeyTarget = null },
            onKeyRemoved = {
                refreshPens()
                refreshTunnelStatus()
            },
        )
    }
}

private fun openHomeForZone(context: Context, zone: String) {
    val url = HogmanModels.homeUrlForZone(zone) ?: return
    val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url))
    context.startActivity(intent)
}

private fun openNetworkSettings(context: Context) {
    val intent = Intent(Settings.ACTION_WIRELESS_SETTINGS).apply {
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    try {
        context.startActivity(intent)
    } catch (_: Throwable) {
        context.startActivity(Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }
}

private fun openVpnSettings(context: Context) {
    val intent = Intent(Settings.ACTION_VPN_SETTINGS).apply {
        addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    }
    try {
        context.startActivity(intent)
    } catch (_: Throwable) {
        context.startActivity(Intent(Settings.ACTION_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
    }
}
