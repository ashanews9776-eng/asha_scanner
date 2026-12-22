package com.ahoura.asha_scanner_ip.core.guard

import java.io.File
import android.app.Notification
import com.ahoura.asha_scanner_ip.core.aether.AetherCliProcessManager
import com.msnguard.vpn.NativeCore
import com.whitedns.whiteaesther.core.NativeAetherBridge
import com.whitedns.whiteaesther.core.NativeEngineListener
import com.whitedns.whiteaesther.core.TunnelHandoff
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import com.ahoura.asha_scanner_ip.MainActivity
import com.ahoura.asha_scanner_ip.R
import android.app.Service
import android.content.ComponentName
import android.content.Intent
import android.content.pm.ServiceInfo
import android.service.quicksettings.TileService
import android.net.IpPrefix
import android.net.ProxyInfo
import android.net.VpnService
import android.os.Build
import android.os.IBinder
import android.os.ParcelFileDescriptor
import android.os.PowerManager
import android.os.SystemClock
import android.util.Log
import org.json.JSONArray
import org.json.JSONObject
import java.net.InetAddress
import java.util.ArrayDeque
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.ScheduledExecutorService
import java.util.concurrent.ScheduledFuture
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import ca.psiphon.PsiphonTunnel
import android.net.ConnectivityManager
import android.net.Network
import android.net.NetworkCapabilities
import android.net.NetworkRequest

/**
 * Protocol sets shared between a rung's config and its winner-detection.
 *
 * Declared top-level (not in the companion) so the ladder property initializer
 * can reference them without depending on companion init order.
 *
 * Every name here was verified to exist as a substring in libgojni.so. The
 * INPROXY-* names are deliberately absent: they are assembled at runtime and do
 * not appear as literals, so passing one risks failing config validation.
 */
private val PROTOCOLS_FRONTED = listOf(
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    "FRONTED-MEEK-QUIC-OSSH",
)

/**
 * Direct-dial protocols, i.e. everything that connects straight to a Psiphon
 * server IP. Used only for winner detection — the direct rung passes no
 * protocol limit at all and lets Psiphon pick.
 */
private val PROTOCOLS_DIRECT = listOf(
    "QUIC-OSSH",
    "TLS-OSSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "SHADOWSOCKS-OSSH",
    "CONJURE-OSSH",
    "OSSH",
    "SSH",
)

/**
 * Every protocol that can cross a SOCKS5 upstream proxy — i.e. TCP only.
 *
 * Used as a HARD limit (`LimitTunnelProtocols`, not the `InitialLimit…`
 * preference) whenever Psiphon runs over WARP. Two separate reasons it has to be
 * a hard limit:
 *
 *  - `InitialLimitTunnelProtocols` is only a preference: once the candidate
 *    budget is spent Psiphon reverts to its full set, which includes the
 *    `INPROXY-WEBRTC-*` entries the bundled server list advertises.
 *  - in-proxy is WebRTC, so it needs raw UDP sockets. A SOCKS5 upstream cannot
 *    carry those, and the field log proves what happens: STUN goes out over the
 *    carrier instead of the tunnel ("Failed get server reflexive address udp4
 *    stun:… timeout while waiting for XORMappedAddr"), ICE gathering takes 34s
 *    instead of ~130ms, and the broker round trip resolves DNS *untunneled*
 *    (`UntunneledResolveIP` → `context deadline exceeded`) on exactly the link
 *    Hamrah-e-Aval null-routes.
 *
 * QUIC-OSSH is absent for the same reason — it is UDP. Psiphon already declines
 * to dial it when an upstream proxy is set (measured: 0 attempts across a full
 * run, against 3 when dialling directly), so naming it here would be a
 * contradiction rather than an option.
 */
private val PROTOCOLS_CDN_FRONTING = listOf(
    "FRONTED-MEEK-CDN-OSSH",
    "FRONTED-MEEK-CDN-HTTP-OSSH",
    "FRONTED-MEEK-CDN-QUIC-OSSH",
)

private val PROTOCOLS_CHAINABLE_DIRECT_IP = listOf(
    "OSSH",
    "TLS-OSSH",
    "SHADOWSOCKS-OSSH",
    "SSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-OSSH",
)

private val PROTOCOLS_CHAINABLE = listOf(
    // Direct IPv4 TCP protocols FIRST: inside WARP/SHARD they bypass DPI completely
    // and require ZERO carrier DNS lookup (connect in 1-3 s across all 425+ servers).
    "OSSH",
    "TLS-OSSH",
    "SHADOWSOCKS-OSSH",
    "SSH",
    "UNFRONTED-MEEK-HTTPS-OSSH",
    "UNFRONTED-MEEK-OSSH",
    "FRONTED-MEEK-OSSH",
    "FRONTED-MEEK-HTTP-OSSH",
    "FRONTED-MEEK-CDN-OSSH",
    "FRONTED-MEEK-CDN-HTTP-OSSH",
)

/**
 * Public DNS resolvers on NON-standard ports, for Psiphon's own resolver.
 *
 * Why this exists, from a field log where Psiphon could not connect at all:
 * every dial died on the same line —
 * `checkDNSAnswerIP#1767: IP is bogon`. The resolver got an *answer*, and the
 * answer was a private-range address, i.e. the operator's DNS hijack. Psiphon
 * correctly refused it, so tactics never loaded and not one of the five bundled
 * FRONTED-MEEK entries could be resolved. `Tunnels: {"count":0}`.
 *
 * The resolvers we put on the TUN (`applyDns`, 1.1.1.1 / 8.8.8.8) do NOT help
 * here. Psiphon's resolver builds its own UDP socket and calls `bindToDevice` on
 * it (upstream `resolver.go`), so it leaves *outside* the TUN, straight onto the
 * operator link where UDP/53 is hijacked no matter which address is targeted.
 *
 * The port is the whole point. The hijack observed intercepts UDP/53; the same
 * providers answering on another port were reached cleanly from an uncensored
 * host. So these are ordinary public resolvers reached where the interception
 * does not sit:
 *
 *  - 208.67.222.222:5353 / 208.67.220.220:5353 — OpenDNS's alternate port
 *  - 9.9.9.9:9953 — Quad9's alternate port
 *
 * Scope, so nobody expects too much of this: it fixes name resolution only. On a
 * network that also blocks the transport itself there is nothing to resolve to,
 * and a chained run never even reaches this code — the outer WARP leg has to be
 * up first, and if it is up then DNS was never the problem. Plain Psiphon is
 * where this pays off.
 */
private val PSIPHON_ALTERNATE_DNS = listOf(
    "208.67.222.222:5353",
    "9.9.9.9:9953",
    "208.67.220.220:5353",
    "1.1.1.1:53",
    "8.8.8.8:53",
    "77.88.8.8:1253",
    "1.0.0.1:53",
)

/**
 * One rung of the Psiphon escalation ladder.
 *
 * Each rung is a complete, self-contained Psiphon config variant plus the time
 * we are willing to spend on it before moving to the next rung. The ladder is
 * ordered by *expected time to first connection on a hostile carrier*, not by
 * how clever the technique is — the cheapest thing that plausibly works goes
 * first so the common case stays fast.
 */
private class PsiphonStrategy(
    val name: String,
    val label: String,
    val timeoutSeconds: Int,
    /**
     * Protocols this rung asks Psiphon to try first.
     *
     * This is only a *preference*: Psiphon falls back to its full protocol set
     * once InitialLimitTunnelProtocolsCandidateCount candidates are exhausted.
     * So the protocol that ends up carrying the tunnel is often not from this
     * list, which is exactly why winner detection reads the live ActiveTunnel
     * notice instead of assuming the active rung won.
     */
    val preferredProtocols: List<String>,
    val configure: (JSONObject) -> Unit,
)

open class GuardVpnService : VpnService(), NativeCore.CoreCallback, PsiphonTunnel.HostService {
    @Volatile
    private var _worker: ExecutorService? = null
    private val worker: ExecutorService
        @Synchronized get() {
            val current = _worker
            return if (current == null || current.isShutdown || current.isTerminated) {
                Executors.newSingleThreadExecutor().also { _worker = it }
            } else {
                current
            }
        }
    private val connected = AtomicBoolean(false)
    private val stopRequested = AtomicBoolean(false)
    private val vpnModeActive = AtomicBoolean(false)
    /**
     * The user paused the tunnel from the notification instead of disconnecting:
     * the session has been torn down, but the service stays alive with a
     * Reconnect action waiting for the next tap. Kept distinct from
     * [userInitiatedStop], which means "stay off" and therefore forbids
     */
    private val paused = AtomicBoolean(false)
    private var tun: ParcelFileDescriptor? = null
    private val lanternLifecycleLock = Any()
    private var pendingTunnel: TunnelHandoff? = null
    @Volatile private var isWomActive = false

    private fun trackTunnel(tunFd: ParcelFileDescriptor): TunnelHandoff =
        TunnelHandoff(tunFd::detachFd, tunFd::close).also { pendingTunnel = it }

    private fun closePendingTunnel() {
        pendingTunnel?.close()
        pendingTunnel = null
    }

    private var lastTrafficSampleMs = 0L
    private var currentTx = 0L
    private var currentRx = 0L
    private var prevTx = 0L
    private var prevRx = 0L
    private var prevSpeedSampleMs = 0L
    private var currentSpeedTx = 0L
    private var currentSpeedRx = 0L
    private var accountedTx = 0L
    private var accountedRx = 0L
    /**
     * Monthly totals held in memory, flushed to disk on a timer.
     *
     * These used to be written through to SharedPreferences on every traffic
     * sample, i.e. roughly once a second for the whole life of a tunnel. That is
     * thousands of `apply()` calls an hour, each one a disk write behind the
     * scenes — expensive on flash and on battery, to persist a counter nobody
     * reads until the traffic screen is opened.
     *
     * Now the counters live here and reach disk every [TRAFFIC_FLUSH_MS] and on
     * teardown. Worst case a hard process kill loses the last few seconds of
     * accounting, which is not a number anything depends on being exact.
     */
    private var monthKey: String? = null
    private var monthTxTotal = 0L
    private var monthRxTotal = 0L
    private var lastTrafficFlushMs = 0L

    /**
     * Whether this session has already recorded its transport as working.
     *
     * A latch, not a state: the recording is idempotent and only the first crossing
     * of the byte threshold matters, so once set every later traffic sample costs a
     * single boolean test instead of a preferences write. Reset per tunnel in
     * [resetSessionTraffic].
     */
    private var plainTransportRecorded = false
    private var storedConfig: String? = null
    private var currentProtocol = "Tunnel"

    /**
     * In-place node swaps performed during this SHARD session.
     *
     * Bounded, because rotation is only the right answer while the failure is one
     * node's. A pool-wide outage or a carrier that has started blocking the whole
     * transport would otherwise have the watchdog swapping nodes every 30 seconds
     * forever, which looks to the user like a tunnel that never settles and never
     * reports anything. After the ceiling the ordinary reconnect path takes over,
     * which does report and does back off.
     */
    private var shardRotations = 0

    /**
     * Consecutive probe failures on an idle SHARD session.
     *
     * Reset by any byte movement or any passing probe. Only [SHARD_STRIKES_BEFORE_ROTATE]
     * in a row justifies replacing the node, because a rotation costs every open
     * connection.
     */
    private var shardStrikes = 0

    /** Ticks skipped by [shouldSampleTraffic] while the screen is off. */
    private var sleepSampleTick = 0

    /** Watchdog ticks skipped before probing an idle SHARD session asleep. */
    private var shardIdleProbeTick = 0

    /**
     * Passive bandwidth observation for the active SHARD node.
     *
     * Deliberately separate from the watchdog's [shardLastRx]: that one is
     * sampled every 30 s to answer "did anything move at all", this one every
     * second to answer "how fast". Sharing a field would make each one's
     * interval corrupt the other's answer.
     *
     * See [observeShardThroughput]. All four are reset at the start of every
     * SHARD session so a new node is never credited with the previous one's peak.
     */
    private var shardPeakKbps = 0
    private var shardSampleRx = 0L
    private var shardSampleAt = 0L
    private var shardThroughputWrittenAt = 0L

    /** Byte counters at the previous watchdog tick, to detect movement. */
    private var shardLastTx = -1L
    private var shardLastRx = -1L
    private var currentVpnIp = ""
    private var currentPing = ""

    /**
     * Country shown on the notification's second line, e.g. "Germany".
     *
     * Empty until something authoritative supplies it. The notification simply
     * omits the segment while it is empty rather than printing a placeholder —
     * an unknown exit country is not worth a line of its own.
     */
    private var currentCountry = ""

    /** Last progress value published, so a repost can reuse it. */
    @Volatile
    private var connectProgress = -1

    /** Polls [TorManager.progress] while Tor bootstraps. */
    private var torProgressTask: java.util.concurrent.ScheduledFuture<*>? = null

    /**
     * Liveness watchdog for an established tunnel. See [startWatchdog].
     */
    private var watchdogTask: java.util.concurrent.ScheduledFuture<*>? = null

    /**
     * True only when the *user* asked to disconnect (dial tap, notification
     * action, kill switch, revoke).
     *
     * The distinction is the whole point of auto-reconnect: a tunnel that dies
     * on its own must come back, and one the user switched off must stay off.
     * [stopRequested] cannot answer this — it is set by every teardown path,
     * including the ones auto-reconnect itself drives.
     */
    private val userInitiatedStop = AtomicBoolean(false)

    /**
     * True once the current session has actually reached CONNECTED.
     *
     * Separates a genuine mid-session drop (which auto-reconnect should recover)
     * from an initial connect that exhausted its entire ladder without ever
     * connecting (which should surface the failure instead of looping
     * "Connection dropped; reconnecting…" forever).
     */
    private val sessionEstablished = AtomicBoolean(false)

    /**
     * Allows subclasses ([com.ahoura.asha_scanner_ip.core.vpn.AshaVpnService]) to
     * tear down any active Guard tunnel quietly before starting a custom/Aether
     * session, without emitting a spurious DISCONNECTED or leaving stop flags set.
     */
    protected fun stopGuardTunnelQuietly() {
        paused.set(false)
        userInitiatedStop.set(false)
        reconnectRequested.set(false)
        killSwitchSealed.set(false)
        cancelAutoReconnect()
        if (connected.get() || tun != null || NativeCore.isRunning() || isWomActive ||
            TorManager.isRunning || TorSocksFront.isRunning || ShardManager.isRunning ||
            ShardSocksFront.isRunning || psiphonTunnel != null || Tun2SocksManager.isRunning
        ) {
            stopTunnel(notify = false, teardownService = false)
        }
        stopRequested.set(false)
        sessionEstablished.set(false)
        connectProgress = -1
        userInitiatedStop.set(false)
    }

    /** Clears stop latches when a subclass starts its own foreground session. */
    protected fun resetStopFlagsForSubclassSession() {
        stopRequested.set(false)
        sessionEstablished.set(false)
        userInitiatedStop.set(false)
        connectProgress = -1
    }

    /** Synchronizes GuardVpnService notification state for subclass sessions (Aether / Custom). */
    protected fun configureSubclassSession(protocolLabel: String, isProxyOnly: Boolean) {
        currentProtocol = protocolLabel
        currentCountry = ""
        proxyMode = isProxyOnly
        vpnModeActive.set(!isProxyOnly)
        paused.set(false)
    }

    private fun applyGuardPacketFilterFlags() {
        val prefs = getSharedPreferences("settings", MODE_PRIVATE)
        TunPacketFilter.applyFlags(
            sinkhole = prefs.getBoolean("guard_dns_sinkhole", false),
            webRtc = prefs.getBoolean("guard_webrtc_block", false),
            quic = prefs.getBoolean("guard_quic_block", false),
            ipv6 = prefs.getBoolean("guard_ipv6_block", false),
        )
    }

    /**
     * A quick reconnect (the notification's Reconnect action) is in flight.
     *
     * Separate from [userInitiatedStop] and [stopRequested] because it answers a
     * third question those two cannot: this teardown is one the user asked for AND
     * must be followed by a start. The native core's `finally` block reads it to
     * decide not to end the service under a restart that is already scheduled.
     */
    private val reconnectRequested = AtomicBoolean(false)

    /**
     * Bumped by every [startTunnel]; captured by each session's worker.
     *
     * The native core's `finally` block runs when the core exits, which on a
     * reconnect is *after* the next session has already been started. Without a
     * way to tell "my own session ended" from "a newer session owns the service
     * now", that block ended the service (or armed the kill switch) underneath the
     * session that replaced it — the Reconnect-reads-as-Disconnect defect, and the
     * same race for auto-reconnect. A monotonic counter answers it exactly, with no
     * dependency on how fast the old core unwinds.
     */
    @Volatile
    private var sessionGeneration = 0

    /**
     * The session that started the Psiphon controller now running.
     *
     * PsiphonTunnel's callbacks carry no identity, so after a reconnect the OLD
     * controller's `onExiting` arrives while the NEW session is already up and gets
     * read as "the tunnel died" — which would tear down a working session and null
     * out its tunnel handle. Comparing this against [sessionGeneration] tells the
     * two apart.
     */
    @Volatile
    private var psiphonGeneration = 0

    /**
     * The blocking TUN is up because a tunnel dropped, and must stay up.
     *
     * Latched rather than derived: between auto-reconnect attempts there is no
     * tunnel and no core to ask, so the only record that traffic is supposed to
     * stay sealed is this flag. Cleared on a verified connect and on a user
     * disconnect — the two events that legitimately end the seal.
     */
    private val killSwitchSealed = AtomicBoolean(false)

    /** Consecutive auto-reconnect attempts since the last verified connect. */
    private var reconnectAttempts = 0

    /** The pending auto-reconnect, so a user action can cancel it. */
    private var reconnectTask: java.util.concurrent.ScheduledFuture<*>? = null

    /** NetworkCallback to detect connectivity restoration and trigger immediate retry. */
    private var connectivityCallback: ConnectivityManager.NetworkCallback? = null

    /** ConnectivityManager reference for unregistering the callback. */
    private var connectivityManager: ConnectivityManager? = null

    /**
     * Set by the Rust-core path when its tunnel ended without the user asking.
     *
     * The core's lifecycle is a blocking call inside a `try/finally`, so unlike
     * the Psiphon and Tor paths the decision "was this a drop or a disconnect"
     * has to be carried from the body of the try into the finally block.
     */
    private var nativeExitWasUnexpected = false

    /** Composited launcher artwork for the notification. Built once. */
    private var cachedBadge: android.graphics.drawable.Icon? = null
    private var psiphonTunnel: PsiphonTunnel? = null
    private var psiphonConfigJson: String = ""
    private var psiphonVpnMode = false
    private var psiphonUdpFilteredLogged = false

    /**
     * Whether THIS session is proxy-only, latched at [startTunnel].
     *
     * Latched rather than read from preferences at each use, and that is
     * load-bearing: the user can open Settings and flip the mode while a tunnel is
     * live, and every teardown decision below has to belong to the session that is
     * actually running. Reading the preference in [stopTunnel] would tear down a
     * VPN session along the proxy path — leaving a TUN open and tun2socks running.
     */
    private var proxyMode = false
    private var psiphonVpnActivated = false
    private var activeSocksPort = 0

    /**
     * True while running Psiphon-over-WARP: the Rust core holds a WARP tunnel and
     * publishes a local SOCKS5 listener, and Psiphon dials out through it.
     *
     * Why this mode exists at all — measured on this VPS, not assumed. Chaining
     * costs latency (0.23s direct vs 0.32s chained on the same protocol) and buys
     * no throughput, so it is NOT a speed feature and must never be the default.
     * What it does buy is an exit IP that belongs to neither layer alone: sites
     * that refuse Cloudflare WARP addresses see a Psiphon egress, and carriers
     * that block every Psiphon dial see only a WARP flow. That is the case this
     * mode is for.
     *
     * One measured consequence shapes the config: with an upstream proxy set,
     * Psiphon never dials QUIC-OSSH (0 attempts across a full run, against 3 when
     * dialling directly). Every protocol it does use is TCP, which the core's
     * SOCKS listener carries — CMD_CONNECT only, and it was never asked for a UDP
     * associate in testing.
     */
    private var chainMode = false

    /**
     * True only for a chain whose inner leg is Psiphon — the one chain shape that
     * reports its own bytes via [onBytesTransferred].
     *
     * [chainMode] is also set for WoW/WireGuard chains, which have no inner
     * counter at all. Treating those the same way froze the UI's traffic counter
     * at zero for the whole session, so the verification gate reported "Tunnel
     * moved no bytes" and tore down tunnels that were passing data. See the
     * "traffic" handler below.
     */
    private var psiphonChained = false

    /**
     * True once an outer transport has been accepted and Psiphon started on it.
     *
     * Distinguishes "this rung failed, try the next" from "the transport carrying a
     * live session just died". Before it is set, an outer leg ending is normal —
     * [raiseOuterLeg] is walking the ladder. After it is set, the same event means
     * the chain has lost its foundation and the UI must be told.
     */
    @Volatile
    private var chainOuterCommitted = false

    @Volatile
    private var provisionedShardOurselves = false

    // Evidence about how the tunnel was actually established, gathered from
    // Psiphon's own notices rather than inferred from which rung was active.
    private var activeTunnelProtocol = ""
    private var inproxyInUse = false

    // --- Psiphon escalation ladder state ---
    // A hostile carrier (Hamrah-e-Aval) null-routes Psiphon's server IPs, so the
    // first rung of the ladder will time out. Rather than sitting on one config
    // for two minutes and giving up, we walk the ladder automatically: each rung
    // gets its own budget, and a timeout promotes us to the next rung without
    // any user interaction.
    @Volatile
    private var _ladderScheduler: ScheduledExecutorService? = null
    private val ladderScheduler: ScheduledExecutorService
        @Synchronized get() {
            val current = _ladderScheduler
            return if (current == null || current.isShutdown || current.isTerminated) {
                Executors.newSingleThreadScheduledExecutor().also { _ladderScheduler = it }
            } else {
                current
            }
        }

    /**
     * Polls [TorSocksFront]'s byte counters while a Tor session is up.
     *
     * Needed because Tor mode is the only path with no push source for traffic:
     * the Rust core emits a `traffic` event and Psiphon calls
     * `onBytesTransferred`, but a Tor session has neither. Without this the UI
     * would sit at 0 B on a working tunnel and the RX verification gate would
     * never arm.
     *
     * One task per second, cancelled on teardown, and it does nothing but read
     * two atomics — the same cost as the existing notification refresh, so this
     * does not add a wakeup source beyond what a connected session already has.
     */
    private var torTrafficTask: java.util.concurrent.ScheduledFuture<*>? = null
    private var ladderIndex = 0
    private var ladderAttempts = 0
    private var ladderTimer: ScheduledFuture<*>? = null
    private val ladderActive = AtomicBoolean(false)
    private val attributionPending = AtomicBoolean(false)

    /**
     * Whether this attempt is the short "preferred country" attempt that runs in
     * front of the ladder.
     *
     * The user's country choice is a preference, and Psiphon has no way to express
     * one: `EgressRegion` is a hard filter, so a pinned country removes every
     * server outside it from the candidate pool. On the worst domestic operator
     * that is fatal — only 5 of the 430 embedded server entries advertise
     * FRONTED-MEEK and every one of them is US/GB, so a pin on any other country
     * deletes the only protocol family that works there.
     *
     * So the country gets one bounded attempt, on the rung that last carried a
     * tunnel on this device, and then the flag clears and the normal ladder runs
     * with no region filter at all. Cost of a wrong country is
     * [REGION_PHASE_TIMEOUT_SECONDS], not a failed connection.
     */
    private var regionPhase = false

    /** The country this session already tried, so it is attempted exactly once. */
    private var regionPhaseTried = ""

    /** True when Asha PoW used SHARD as its 2-hop outer leg on port CHAIN_SOCKS_PORT. */
    @Volatile
    private var chainOuterIsShard = false


    /**
     * The escalation ladder, ordered by *measured* time-to-connect on a hostile
     * carrier, using the Build #65 field logs from Hamrah-e-Aval and SamanTel.
     *
     * What those logs proved:
     *
     *  - On Hamrah-e-Aval every direct dial fails at the TCP layer:
     *    TLS-OSSH, UNFRONTED-MEEK-HTTPS-OSSH, OSSH and SSH candidates all end in
     *    "connect: connection timed out" / "i/o timeout" from tcpDial#308. Not
     *    resets, not TLS errors — the packets never arrive. The carrier
     *    null-routes Psiphon server IPs.
     *  - Only FRONTED-MEEK works there, because it dials a CDN edge instead of a
     *    Psiphon-owned IP. It connected on FRONTED-MEEK-HTTP-OSSH in 33s.
     *  - The old first rung ("443-only protocols") therefore burned its entire
     *    45s budget for nothing before the fronted rung even started, which is
     *    the whole reason connecting felt slow.
     *  - On SamanTel a plain direct QUIC-OSSH dial won in seconds, so direct
     *    protocols must stay reachable early for carriers that do not block.
     *
     * Hence the order: fronted first (the only path that works on the hostile
     * carrier), then wide-open direct (fast where nothing is blocked), then
     * in-proxy (slowest, needs a broker plus WebRTC/ICE negotiation).
     *
     * The rung that actually carries the tunnel is remembered per device, so
     * after one successful connect each SIM starts on its own best rung and the
     * ordering here only matters for the very first attempt.
     */
    private val psiphonLadderChained: List<PsiphonStrategy> = listOf(
        PsiphonStrategy(
            name = "WARP-CHAIN",
            label = "tunneled over outer leg (direct TCP)",
            timeoutSeconds = 22,
            preferredProtocols = PROTOCOLS_CHAINABLE,
        ) { config ->
            // DisableTactics on rung 1 stops stored/Iran remote tactics from
            // forcing INPROXY-WEBRTC-* over the TCP-only SOCKS5 upstream.
            // Prioritize direct-IPv4 TCP protocols first so zero carrier DNS is needed.
            config.put("DisableTactics", true)
            config.put("InitialLimitTunnelProtocols", JSONArray(PROTOCOLS_CHAINABLE_DIRECT_IP))
            config.put("InitialLimitTunnelProtocolsCandidateCount", 16)
            config.put("LimitTunnelProtocols", JSONArray(PROTOCOLS_CHAINABLE))
            config.put("ConnectionWorkerPoolSize", 18)
            config.put("InproxyEnabled", false)
            config.put("InproxyAllowClient", false)
        },
        PsiphonStrategy(
            name = "WARP-TACTICS",
            label = "tunneled over outer leg (live tactics)",
            timeoutSeconds = 35,
            preferredProtocols = PROTOCOLS_CHAINABLE,
        ) { config ->
            config.put("LimitTunnelProtocols", JSONArray(PROTOCOLS_CHAINABLE))
            config.put("ConnectionWorkerPoolSize", 16)
            config.put("InproxyEnabled", false)
            config.put("InproxyAllowClient", false)
        },
    )

    private val psiphonLadder: List<PsiphonStrategy> = listOf(
        PsiphonStrategy(
            name = "A",
            label = "domain-fronted & edge",
            timeoutSeconds = 15,
            preferredProtocols = PROTOCOLS_FRONTED,
        ) { config ->
            // Try domain-fronted entries first with high priority, but don't hard-lock
            // LimitTunnelProtocols to 5 Akamai entries so unfronted/OSSH can follow immediately.
            config.put("InitialLimitTunnelProtocols", JSONArray(PROTOCOLS_FRONTED))
            config.put("InitialLimitTunnelProtocolsCandidateCount", 10)
            config.put("ConnectionWorkerPoolSize", 16)
            config.put("NetworkLatencyMultiplier", 1.5)
            applyTacticsOverride(config)
        },
        PsiphonStrategy(
            name = "D",
            label = "all protocols (direct & tactics)",
            timeoutSeconds = 20,
            preferredProtocols = PROTOCOLS_DIRECT,
        ) { config ->
            config.put("ConnectionWorkerPoolSize", 16)
        },
        PsiphonStrategy(
            name = "C",
            label = "in-proxy (peer relay)",
            timeoutSeconds = 35,
            preferredProtocols = emptyList(),
        ) { config ->
            config.put("InproxyEnabled", true)
            config.put("InproxyAllowClient", true)
            config.put("InproxySkipAwaitFullyConnected", true)
            config.put("ConnectionWorkerPoolSize", 16)
            config.put("NetworkLatencyMultiplier", 2.0)
        },
    )

    /**
     * The ladder actually in use for this session.
     * Chained runs use [psiphonLadderChained] directly with all TCP protocols across all 425 servers,
     * connecting in 1-2s over the established WARP tunnel.
     */
    private val activeLadder: List<PsiphonStrategy>
        get() = if (chainMode) psiphonLadderChained else psiphonLadder

    /**
     * Where the last-working rung is remembered, per mode.
     *
     * Chained and unchained runs have different ladders, so an index means
     * different things in each. Sharing one key is what put the chain on rung C to
     * begin with.
     */
    private fun winningStrategyKey(): String =
        if (chainMode) "psiphon_winning_strategy_chained" else "psiphon_winning_strategy"

    /** Where the ladder composition that produced the remembered index is stored. */
    private fun ladderShapeKey(): String = winningStrategyKey() + "_shape"

    /**
     * The rung composition currently in use, e.g. "A,D,C".
     *
     * The remembered rung is persisted as a plain index into [activeLadder], so it
     * is only meaningful for the exact ladder that wrote it. Every past change to
     * the rung list silently repointed it: the ladder once had a rung B, and an
     * index of 1 meant "443-only protocols" then and "all protocols (direct)" now.
     */
    private fun ladderSignature(): String = activeLadder.joinToString(",") { it.name }

    /**
     * The rung this connect should start on.
     *
     * Reads the remembered index only when the ladder still has the shape it had
     * when that index was written. After an app update that adds, removes or
     * reorders rungs the stored number points somewhere else, and the cost is a
     * full rung timeout on the first connect after every update — on precisely the
     * carrier where the user already found a working path. Falling back to rung 0
     * is honest: the ladder's own ordering is the best guess when there is no
     * valid memory, and the next successful connect rewrites it.
     */
    private fun rememberedRungIndex(): Int {
        val prefs = getSharedPreferences("settings", MODE_PRIVATE)
        val shape = ladderSignature()
        val storedShape = prefs.getString(ladderShapeKey(), null)
        if (storedShape != shape) {
            // Drop the stale index and record the new shape, so this happens once
            // per update rather than on every connect.
            prefs.edit()
                .remove(winningStrategyKey())
                .putString(ladderShapeKey(), shape)
                .apply()
            if (storedShape != null) {
                ConnectionLog.record(
                    "Strategy list changed ($storedShape -> $shape) — " +
                        "discarding the remembered strategy and starting from the top"
                )
            }
            return 0
        }
        return prefs.getInt(winningStrategyKey(), 0)
            .coerceIn(0, activeLadder.size - 1)
    }

    companion object {
        const val LOG_TAG = "GuardVpnService"
        private const val DEFERRED_IDENTITY_PROXY = "__deferred__"
        /**
         * Ceiling on in-place SHARD node swaps per session.
         *
         * 6 covers the case this exists for — a handful of dead entries in a pool
         * that is otherwise fine — without letting a pool-wide outage hide behind
         * endless rotation. At the 30-second watchdog interval that is three
         * minutes of trying before the session is reported as lost.
         */
        private const val MAX_SHARD_ROTATIONS = 6

        /**
         * Probe misses in a row before the node is replaced.
         *
         * Two, i.e. a full minute of an idle tunnel failing to answer, at the 30 s
         * watchdog interval. One was measured to be far too eager: see the
         * traffic-beats-probes note in [tunnelIsDead].
         */
        private const val SHARD_STRIKES_BEFORE_ROTATE = 2

        /** Traffic-sample interval with the screen off, in seconds. */
        private const val SLEEP_SAMPLE_TICKS = 15

        /**
         * Watchdog ticks between SHARD probes when the screen is off and the
         * tunnel is idle. 10 × 30 s = one probe every five minutes.
         */
        private const val SHARD_SLEEP_PROBE_TICKS = 10

        /**
         * Lowest one-second rate accepted as a bandwidth measurement, in kbit/s.
         *
         * 500 kbit/s is about 60 KB in a second: more than keepalives and chat
         * traffic, less than any real page load or download, so the observation
         * only fires when the user actually asked the node for something.
         */
        private const val SHARD_THROUGHPUT_FLOOR_KBPS = 500

        /**
         * How often the observed peak may be written to [ShardHealth], in ms.
         *
         * The peak is tracked in memory on every sample; only the persist is
         * rate-limited, so nothing is lost by making this generous.
         */
        private const val SHARD_THROUGHPUT_WRITE_INTERVAL_MS = 60_000L

        const val ACTION_CONNECT = "com.ahoura.asha_scanner_ip.core.guard.CONNECT"
        const val ACTION_DISCONNECT = "com.ahoura.asha_scanner_ip.core.guard.DISCONNECT"
        const val ACTION_PAUSE = "com.ahoura.asha_scanner_ip.core.guard.PAUSE"
        /**
         * With [ACTION_DISCONNECT]: tear the tunnel down but keep the Service
         * alive (no stopSelf). AshaVpnService uses this when handing the tunnel
         * over to a custom-profile session right after the teardown.
         */
        const val EXTRA_KEEP_SERVICE = "extra_keep_service"
        const val ACTION_RECONNECT = "com.ahoura.asha_scanner_ip.core.guard.RECONNECT"
        const val ACTION_NOTIFICATION_HEALTH = "com.ahoura.asha_scanner_ip.core.guard.NOTIFICATION_HEALTH"
        const val ACTION_STATUS = "com.ahoura.asha_scanner_ip.core.guard.STATUS"
        const val EXTRA_CONFIG = "config"
        const val EXTRA_STATUS = "status"
        const val EXTRA_DETAIL = "detail"
        const val EXTRA_TRAFFIC_TX = "traffic_tx"
        const val EXTRA_TRAFFIC_RX = "traffic_rx"
        const val EXTRA_TRAFFIC_SPEED_TX = "traffic_speed_tx"
        const val EXTRA_TRAFFIC_SPEED_RX = "traffic_speed_rx"
        const val EXTRA_TRAFFIC_MONTH_TX = "traffic_month_tx"
        const val EXTRA_TRAFFIC_MONTH_RX = "traffic_month_rx"
        const val EXTRA_NOTIFICATION_IP = "notification_ip"
        const val EXTRA_NOTIFICATION_PING = "notification_ping"

        /**
         * Country the tunnel exits in, for the notification's second line.
         *
         * Sent by the activity once its geolocation lookup lands, because that
         * lookup is a property of the address rather than of the route and the
         * service has no reason to duplicate it. Psiphon also fills this in
         * directly from `onConnectedServerRegion`, which is authoritative and
         * arrives earlier.
         */
        const val EXTRA_NOTIFICATION_COUNTRY = "notification_country"

        /**
         * 0..100 while connecting, or -1 when this status carries no measurable
         * progress.
         *
         * Deliberately not a fabricated animation: every value published here is
         * a real milestone the service has actually reached (see
         * [publishProgress]), and for Tor it is the bootstrap percentage Tor
         * itself reports. A progress bar that moves on a timer while nothing
         * happens is worse than no progress bar.
         */
        const val EXTRA_PROGRESS = "progress"

        /**
         * Accent used for the notification's icon tint and header text.
         *
         * Sampled from the launcher artwork's neon ring (#70E0B0 region), so the
         * shade row and the app icon read as the same brand.
         */
        private const val NOTIFICATION_ACCENT = 0xFF70E0B0.toInt()

        /** Preference key for the auto-reconnect toggle. */
        const val AUTO_RECONNECT_PREF = "auto_reconnect"

        /**
         * Auto-reconnect is ON by default.
         *
         * The standing requirement for this app is one-click connect on a hostile
         * network. A tunnel that dies at 3am and stays dead until the user notices
         * their apps are offline is the same failure as not connecting at all, so
         * recovery is not an opt-in feature. An explicit "off" from the user is
         * still honoured — the key is written on every toggle.
         */
        const val AUTO_RECONNECT_DEFAULT = true

        /**
         * Preference key for local-network access.
         *
         * Read by [lanBypassEnabled], which also migrates the older `lan_sharing`
         * value forward, and written by the Settings switch. Absent means off:
         * everything, LAN destinations included, goes through the tunnel.
         */
        const val LAN_BYPASS_PREF = "lan_bypass"

        /** How often the liveness watchdog checks an established tunnel. */
        private const val WATCHDOG_INTERVAL_S = 30L

        /** Auto-reconnect backoff in seconds; the last entry repeats forever. */
        private val RECONNECT_BACKOFF_S = longArrayOf(3, 8, 15, 25)

        /**
         * Quick-reconnect timings.
         *
         * [RECONNECT_SETTLE_MS] is the gap before the restart begins: long enough
         * for stopTunnel's inline teardown to finish on the SOCKS-front paths,
         * short enough that the user reads it as a reconnect and not a dropout.
         * [RECONNECT_CORE_WAIT_MS] then bounds the wait for the Rust core to
         * actually exit — it holds a socket the next start needs, and starting on
         * top of a live core returns "already running" instead of a tunnel. The
         * ceiling exists so a wedged core degrades to a failed reconnect the user
         * can retry, rather than a silent hang. It matches [OUTER_STOP_GRACE_MS]
         * on purpose: that constant documents the same wait (aether_stop only
         * raises a flag, and RUNNING clears when the tunnel task unwinds), and a
         * chained session is the slow case — undershooting it would fail the
         * restart on "core still busy" instead of waiting one more second.
         */
        private const val RECONNECT_SETTLE_MS = 600L
        private const val RECONNECT_CORE_WAIT_MS = 6_000
        private const val RECONNECT_POLL_MS = 100L

        /** Exit address measured by the core from inside the tunnel. */
        const val EXTRA_EXIT_IP = "exit_ip"
        const val STATUS_CONNECTING = "connecting"
        const val STATUS_STARTING = "starting"
        const val STATUS_SCANNING = "scanning"
        const val STATUS_CONNECTED = "connected"
        const val STATUS_DISCONNECTED = "disconnected"
        const val STATUS_FAILED = "failed"
        /**
         * Deliberately a new id, not a rename.
         *
         * A channel's lock-screen visibility is fixed at creation: after the first
         * `createNotificationChannel` call Android ignores every later change to
         * that field, so patching the old channel in place would have shipped a
         * build where the code says PUBLIC and the device still behaves as before
         * for everyone who already had the app installed. A fresh id is created
         * fresh, with the new visibility, and [CHANNEL_ID_LEGACY] is deleted so the
         * user is not left with two VPN rows in notification settings.
         */
        const val CHANNEL_ID = "vpn_channel_v2"

        /** The pre-1.4.0 channel, deleted on first foreground start. */
        private const val CHANNEL_ID_LEGACY = "vpn_channel"

        /**
         * Marks a config as Psiphon-over-WARP.
         *
         * Deliberately not a `protocol` value the core knows: the core never sees
         * this string. `startTunnel` reads it, runs the two legs itself (core in
         * SOCKS mode + the Psiphon Go library on top), and hands each leg the
         * protocol name it actually understands.
         */
        const val CHAIN_PROTOCOL_MARKER = "PSIPHON-OVER-WARP"

        /**
         * How long to wait for a rejected outer leg to actually stop.
         *
         * `aether_stop` only raises a flag; the core's RUNNING guard clears when the
         * tunnel task unwinds. Starting the next rung before then gets "Aether tunnel
         * already running" and fails it for the wrong reason.
         */
        private const val OUTER_STOP_GRACE_MS = 6_000L

        /**
         * How long a freshly started outer rung has to raise the core's RUNNING flag.
         *
         * `startProxy` is spawned on its own thread, so for a moment after the call
         * the core is legitimately not running yet. Without this grace the readiness
         * loop would read that gap as "the rung died" and reject every transport
         * instantly.
         */
        private const val OUTER_START_GRACE_MS = 3_000L

        /**
         * Budget for the preferred-country attempt that runs in front of the ladder.
         *
         * Deliberately short. `EgressRegion` is a hard filter, so this attempt runs
         * against one country's servers only — if that country is reachable it
         * answers quickly, and if it is not, every extra second is time stolen from
         * the ladder that will actually connect. 25s covers a fronted CDN handshake
         * (measured at 33s on the worst operator *without* a filter, where the win
         * came from a rung with a 60s budget) while keeping the worst case for a
         * wrong country to roughly half a minute.
         */
        private const val REGION_PHASE_TIMEOUT_SECONDS = 25

        const val NOTIFICATION_ID = 1
        const val TRAFFIC_PREFS = "traffic_stats"
        const val TRAFFIC_MONTH = "month"
        const val TRAFFIC_TX = "tx"
        const val TRAFFIC_RX = "rx"

        /**
         * Schema version of [TRAFFIC_PREFS], bumped when stored totals become
         * untrustworthy and have to be discarded rather than migrated.
         *
         * 1 = totals written before the monthly-inflation fix.
         */
        const val TRAFFIC_SCHEMA = "schema"
        const val TRAFFIC_SCHEMA_VERSION = 1

        /**
         * How often the monthly traffic counters are written to disk while a
         * tunnel is up. Teardown always flushes, so this only bounds what a hard
         * process kill can lose.
         */
        private const val TRAFFIC_FLUSH_MS = 60_000L

        /**
         * In-tunnel RX bytes that count as "this transport really works".
         *
         * Mirrors `MainActivity.VERIFY_MIN_RX_BYTES` on purpose — the two answer the
         * same question ("did real payload arrive?") and drifting apart would let one
         * of them accept a tunnel the other rejects. Not shared as one constant
         * because the activity's copy also documents the verification gate's own
         * retry loop; if either changes, change both.
         */
        private const val VERIFIED_RX_BYTES = 4_096L


        /**
         * elapsedRealtime at the moment the tunnel last reached CONNECTED, or 0
         * when it is down. The activity reads this so a session timer survives
         * the UI being destroyed and recreated (rotation, screen off, returning
         * from Recents) instead of restarting from zero on every rebind.
         *
         * Volatile and static because the service and the activity are different
         * lifecycles in the same process; it is a plain timestamp, so a stale
         * read is harmless.
         */
        @Volatile
        private var connectedSince = 0L

        fun connectedSinceElapsed(): Long = connectedSince

        /**
         * The exit address the core last measured from inside the tunnel, or "".
         *
         * Static for the same reason as [connectedSince], but it fixes a sharper
         * bug. The core measures the exit exactly once per tunnel, about a second
         * after the first byte crosses (`ExitProbe` in tun.rs goes to `Done` and
         * stops ticking — deliberately, since waking the loop forever costs
         * battery). That measurement is announced with a single broadcast.
         *
         * Connect from the Quick Settings tile and there is no activity alive at
         * that moment, and the receiver is registered in `onStart` rather than in
         * the manifest — so the broadcast reaches nobody and the only measurement
         * of the session is lost. Opening the app afterwards then finds its own
         * `coreExitIp` empty and, correctly refusing to ask over the carrier link
         * (we are excluded from our own TUN, so the answer would be the carrier's
         * address), sits on "measuring…" for the rest of the session.
         *
         * The service outlives the UI, so it keeps the answer here and the
         * activity reads it on start. The notification already showed this value
         * while the card claimed to be measuring; now both read the same source.
         */
        @Volatile
        private var lastExitIp = ""

        fun lastMeasuredExitIp(): String = lastExitIp
    }

    override fun onBind(intent: Intent?): IBinder? = super.onBind(intent)

    override fun bindToDevice(fd: Long) {
        if (!protect(fd.toInt())) {
            throw PsiphonTunnel.Exception("protect(fd=$fd) failed")
        }
    }

    override fun onListeningSocksProxyPort(port: Int) {
        // An older controller still unwinding can publish its port after the new
        // session has published its own. Taking it would point tun2socks at a
        // listener that is about to close. See [psiphonGeneration].
        if (psiphonGeneration != sessionGeneration) {
            ConnectionLog.record("Ignoring a stale Psiphon SOCKS port from an older controller")
            return
        }
        activeSocksPort = port
        ConnectionLog.record("Psiphon SOCKS proxy listening on port $port")
        if (CoreConfig.lanSharingEnabled(this)) {
            val host = CoreConfig.localNetworkAddress(this)
            if (host != null) {
                ConnectionLog.record("LAN sharing: SOCKS5 at $host:$port")
            } else {
                ConnectionLog.record(
                    "LAN sharing is on but this device has no local network address — " +
                        "turn on the hotspot or join a Wi-Fi network"
                )
                // The inputs, not just the verdict. Two builds in a row got this
                // answer wrong and the only evidence was a screenshot of the row.
                ConnectionLog.record("LAN survey: " + CoreConfig.describeLocalNetworks(this))
            }
        }
    }

    /**
     * Only fires when LAN sharing wrote LocalHttpProxyPort — see buildPsiphonConfig.
     * Logged with the address because that is what the user has to type on the other
     * device, and an "it's on" message they cannot act on is worthless.
     */
    override fun onListeningHttpProxyPort(port: Int) {
        val host = CoreConfig.localNetworkAddress(this)
        if (host != null) {
            ConnectionLog.record("LAN sharing: HTTP proxy at $host:$port")
        } else {
            ConnectionLog.record("LAN sharing: HTTP proxy listening on port $port")
        }
    }

    override fun onConnecting() {
        ConnectionLog.record("Psiphon connecting")
    }

    override fun onConnected() {
        ConnectionLog.record("Psiphon connected — upstream tunnel ready")
        // Same guard as the other callbacks: an older controller can report connected
        // while unwinding, and this method goes on to start tun2socks. Doing that for
        // a dying controller would replace a healthy data path with a dead one.
        if (psiphonGeneration != sessionGeneration) {
            ConnectionLog.record("An older Psiphon controller reported connected; ignored")
            return
        }
        // A tunnel exists: disarm the watchdog so it cannot tear down a working
        // connection.
        ladderActive.set(false)
        cancelLadderTimer()
        ladderAttempts = 0
        // The preferred-country attempt succeeded, or we were already past it.
        // Either way the phase is over: Psiphon's NetworkMonitor can restart the
        // controller on its own, and leaving the flag set would re-arm a filtered
        // candidate pool on a tunnel that is already working.
        if (regionPhase) {
            regionPhase = false
            ConnectionLog.record(
                "Connected in preferred country ${PsiphonRegions.name(regionPhaseTried)}"
            )
        }

        // Attribution is NOT done here. The ActiveTunnel notice that names the
        // protocol arrives *after* this callback — both field logs show it one
        // line below "Psiphon connected" — so at this point activeTunnelProtocol
        // is still empty and any decision would be a guess. See
        // scheduleLadderAttribution() for the deferred, evidence-based version.
        scheduleLadderAttribution()

        val port = activeSocksPort
        if (port <= 0) {
            failAndStop("Psiphon SOCKS port unavailable")
            return
        }
        val socksProxy = "127.0.0.1:$port"

        if (!psiphonVpnMode) {
            // PROXY MODE: no TUN, so nothing to bridge — the listener IS the
            // deliverable. Everything the VPN path gets from tun2socks coming up has
            // to be done here instead, or the UI sits on "Connecting" over a working
            // proxy: mark connected, replace the placeholder notification, and arm
            // the watchdog.
            //
            // Reached by a CHAINED SOCKS session too, and the log says which: the
            // two are indistinguishable otherwise, and knowing whether a WARP leg
            // sits under the listener is the first question a support log has to
            // answer.
            ConnectionLog.record(
                if (chainMode) {
                    "SOCKS5 proxy ready at $socksProxy — Psiphon is riding the WARP leg; " +
                        "set it in an app to route that app"
                } else {
                    "SOCKS5 proxy ready at $socksProxy — set it in an app to route that app"
                }
            )
            connected.set(true)
            // The one thing that makes every UI surface see this session at all:
            // neither the Rust core nor tun2socks is running, so without it
            // TunnelStatus.isActive() is false and the dial, the tile and the
            // header all read "not connected" over a working proxy.
            TunnelStatus.isProxyMode = true
            repostNotification()
            sendStatus(STATUS_CONNECTED)
            startWatchdog()
            return
        }

        // VPN MODE: TUN is already up (created in startTunnel() before Psiphon
        // started). tun2socks keeps running across Psiphon rotations — the SOCKS
        // port is fixed, so a rotation only breaks in-flight upstream sockets and
        // lwIP resets those individual flows while the TUN device stays up.
        if (psiphonVpnActivated && TunEngineManager.isRunningAny) {
            ConnectionLog.record("Psiphon reconnected — tun2socks still routing, nothing to do")
            sendStatus(STATUS_CONNECTED)
            return
        }

        if (tun == null && !proxyMode) {
            val address = Tun2SocksManager.selectPrivateAddress()
            val psiphonMtu = MtuConfig.get(this, MtuConfig.Method.PSIPHON)
            ConnectionLog.record("Chain: establishing VPN interface now that tunnel is connected")
            val b = Builder()
                .setSession("Asha Guard")
                .setMtu(psiphonMtu)
                .addAddress(address.ipAddress, address.prefixLength)
                .addRoute("0.0.0.0", 0)
                .addRoute(address.subnet, address.prefixLength)
            if (TunEnginePref.isHev(this)) {
                b.addDnsServer(HevEngine.MAP_DNS_ADDRESS)
            } else {
                b.addDnsServer(address.router)
                b.addDnsServer("1.1.1.1")
                b.addDnsServer("8.8.8.8")
            }
            tun = b
                .applyLanAccess(tun = address)
                .applyIranBypass()
                .applySplitTunneling()
                .establish()
            vpnModeActive.set(true)
            ConnectionStepsStore.note("Creating device VPN interface")
        }

        val tunFd = tun
        if (tunFd == null) {
            failAndStop("VPN interface missing")
            return
        }

        val psiphonMtu = MtuConfig.get(this, MtuConfig.Method.PSIPHON)
        val targetPsiphonTun = if (TunEnginePref.isHev(this)) {
            tunFd
        } else {
            applyGuardPacketFilterFlags()
            TunPacketFilter.attach(tunFd, psiphonMtu)
        }
        val bridged = TunEngineManager.start(this, targetPsiphonTun, port, mtu = psiphonMtu, psiphon = true)
        if (targetPsiphonTun !== tunFd) runCatching { targetPsiphonTun.close() }
        if (!bridged) {
            failAndStop(Tun2SocksManager.lastError.ifBlank { "Could not start whole-device routing" })
            return
        }
        psiphonVpnActivated = true
        ConnectionLog.record("Whole-device routing active via tun2socks → $socksProxy")
        connected.set(true)
        ConnectionStepsStore.update(ConnectionPhase.CONNECTED, 100, "Asha PoW ready")
        ConnectionStepsStore.note("Asha PoW ready")
        // Replace the placeholder "Connecting..." notification immediately. It used
        // to be overwritten by the first traffic sample from the Rust core; with
        // tun2socks the first sample can be seconds away, so the notification
        // would sit on "Connecting..." while the device was fully tunnelled.
        repostNotification()
        sendStatus(STATUS_CONNECTED)
        startWatchdog()
    }

    override fun onExiting() {
        ConnectionLog.record("Psiphon exiting")
        // A controller from a previous session, unwinding after a reconnect already
        // brought a new one up. Its callbacks are indistinguishable from the live
        // controller's, so without this the old one's exit would null the new
        // tunnel handle and be reported as a drop.
        if (psiphonGeneration != sessionGeneration) {
            ConnectionLog.record("An older Psiphon controller exited; current session untouched")
            return
        }
        psiphonTunnel = null
        // Psiphon hit its own EstablishTunnelTimeout and shut the controller down.
        // That is the definitive "this rung is dead" signal, and it arrives before
        // our watchdog's grace period expires — so escalate now instead of leaving
        // the user staring at a stalled spinner for another 8 seconds.
        // Guarded: a user-initiated stop also lands here, and so does a teardown
        // that follows a successful connection.
        if (!stopRequested.get() && !psiphonVpnActivated && ladderActive.get()) {
            escalateLadder()
        }
        // The controller exiting *after* a session was established is the silent
        // death the field report describes: Psiphon is gone, tun2socks keeps
        // routing into nothing, and without this the app would sit there claiming
        // to be connected. Handled here rather than waiting up to 30s for the
        // watchdog tick, because this callback is the definitive signal.
        //
        // In proxy mode psiphonVpnActivated is never set (there is no tun2socks to
        // activate), so `connected` alone is what marks an established session —
        // otherwise a dead proxy would keep claiming to be up.
        if (!stopRequested.get() && !userInitiatedStop.get() &&
            (psiphonVpnActivated || proxyMode) && connected.get()
        ) {
            onTunnelLost("the Psiphon tunnel stopped")
        }
    }

    override fun onClientAddress(address: String?) {
        if (!address.isNullOrBlank()) {
            ConnectionLog.record("Psiphon exit IP: $address")
            getSharedPreferences("settings", MODE_PRIVATE).edit()
                .putString("last_ip", address).apply()
        }
    }

    override fun onHomepage(homepage: String?) {
        ConnectionLog.record("Psiphon homepage: ${homepage ?: "—"}")
    }

    override fun onClientRegion(region: String?) {
        if (!region.isNullOrBlank()) ConnectionLog.record("Psiphon region: $region")
    }

    /**
     * Psiphon's live list of countries it can currently egress from.
     *
     * Cached because it is the only authoritative source: the 430 embedded server
     * entries age, and the picker must not offer a country the network cannot
     * actually reach. Arrives on every handshake, tunnel or not.
     */
    override fun onAvailableEgressRegions(regions: MutableList<String>?) {
        val list = regions?.filterNotNull().orEmpty()
        if (list.isEmpty()) return
        PsiphonRegions.remember(this, list)
        ConnectionLog.record("Psiphon egress countries available: ${list.size}")
    }

    /**
     * Which country the established tunnel actually exits in.
     *
     * Logged next to the preference so a mismatch is visible: with the country
     * treated as a preference rather than a pin, exiting somewhere else is the
     * expected outcome of a failed region phase, not a bug.
     */
    override fun onConnectedServerRegion(region: String?) {
        if (region.isNullOrBlank()) return
        val wanted = CoreConfig.egressRegion(this)
        val exitedIn = PsiphonRegions.name(region)
        ConnectionLog.record(
            if (wanted == null || wanted == region.uppercase()) {
                "Exit country: $exitedIn ($region)"
            } else {
                "Exit country: $exitedIn ($region) — ${PsiphonRegions.name(wanted)} was preferred but unavailable"
            }
        )
        getSharedPreferences("settings", MODE_PRIVATE).edit()
            .putString("last_exit_region", region.uppercase()).apply()
        // Psiphon knows its own egress country, which is both earlier and more
        // reliable than the activity's geolocation lookup. One repost, on a
        // change the user can see.
        if (currentCountry != exitedIn) {
            currentCountry = exitedIn
            repostNotification()
        }
    }

    override fun onBytesTransferred(sent: Long, received: Long) {
        // Psiphon's own byte counters are the traffic source in both modes: in VPN
        // mode the Rust core is out of the data path, and in proxy mode there is no
        // TUN to count at all. These arrive as deltas, not totals.
        //
        // The old guard here was `if (!psiphonVpnMode) return`, written when the only
        // way psiphonVpnMode could be false was "no Psiphon session". With proxy mode
        // restored that is no longer true, and keeping it would freeze data usage and
        // the notification at zero for the entire proxy session.
        if (!psiphonVpnMode && !proxyMode) return
        currentTx += sent
        currentRx += received
        updateTrafficNotification(currentTx, currentRx)
    }

    override fun onDiagnosticMessage(message: String) {
        if (message.contains("s0 proxy accept error") &&
            message.contains("0x03, not 0x01")
        ) {
            // Count, don't print: one line per session is enough to prove the
            // filter is live without drowning the next real diagnostic.
            if (!psiphonUdpFilteredLogged) {
                psiphonUdpFilteredLogged = true
                ConnectionLog.record("Psiphon: UDP ASSOCIATE not supported — filtered (TCP sites unaffected)")
            }
            return
        }
        ConnectionLog.record("Psiphon: $message")
        // Capture the protocol that actually carried the tunnel.
        //
        // InitialLimitTunnelProtocols is a preference, not a constraint: once the
        // candidate budget is spent Psiphon reverts to its full protocol set. Both
        // reported field logs proved this — Hamrah-e-Aval ended on
        // FRONTED-MEEK-OSSH (rung A's protocol) while rung B was active, and
        // SamanTel ended on plain OSSH with an in-proxy broker (rung C's mechanism)
        // while rung B was active. Attributing the win to the active rung was
        // therefore wrong in both cases, and persisting that wrong rung meant the
        // next connect started from a strategy that had not actually worked.
        if (message.startsWith("ActiveTunnel:")) {
            runCatching {
                val protocol = JSONObject(message.substringAfter("ActiveTunnel:").trim())
                    .optString("protocol")
                if (protocol.isNotBlank()) activeTunnelProtocol = protocol
            }
        }
        // An in-proxy broker selection is decisive evidence the peer-relay path is
        // in play, regardless of which OSSH variant rides on top of it.
        if (message.contains("inproxy: selected broker")) {
            inproxyInUse = true
        }
    }

    override fun getContext(): android.content.Context = this

    override fun getPsiphonConfig(): String = psiphonConfigJson

    private fun applyCdnFronting(config: JSONObject) {
        val customSni = CoreConfig.parseCdnSniList(CoreConfig.cdnSniHostnames(this))
        val edgeSni = customSni.firstOrNull().orEmpty()
        val overrides = JSONArray()
        val dialAddresses = HashSet<String>()

        val fastlyVerify = JSONArray(
            listOf(
                "www.python.org", "pypi.org", "fastly.com", "www.fastly.com",
                "developer.fastly.com", "githubassets.com", "github.com",
                "github.io", "githubusercontent.com",
            )
        )
        val fastlyAlpn = JSONArray(listOf("h2", "http/1.1"))
        overrides.put(
            cdnOverride(
                id = "fastly-provider",
                matchProvider = JSONArray(listOf("(?i)fastly")),
                matchDial = null,
                dialAddress = "pypi.org",
                sni = "pypi.org",
                verifyNames = fastlyVerify,
                alpn = fastlyAlpn,
            )
        )
        overrides.put(
            cdnOverride(
                id = "fastly-address",
                matchProvider = null,
                matchDial = JSONArray(listOf("(?i)(fastly|pypi|python|github)")),
                dialAddress = "pypi.org",
                sni = "pypi.org",
                verifyNames = fastlyVerify,
                alpn = fastlyAlpn,
            )
        )

        val userEdges = CoreConfig.parseCdnIpList(CoreConfig.cdnEdgeIps(this))
        val allEdges = userEdges + CoreConfig.CDN_EDGE_IPS
        allEdges.forEachIndexed { index, ip ->
            if (dialAddresses.add(ip)) {
                overrides.put(
                    cdnEdgeOverride(
                        id = if (index < userEdges.size) "user-edge-$index" else "edge-$index",
                        ipAddress = ip,
                        customSni = edgeSni,
                    )
                )
            }
        }

        config.put("FrontedMeekDialOverrides", overrides)
        config.put("FrontedMeekDialOverridesProbability", 1.0)
        config.put("FrontedMeekCDNScanUseBuiltInSpec", true)

        if (userEdges.isNotEmpty()) {
            val spec = JSONObject().apply {
                put("IPCandidates", JSONArray(userEdges))
                if (customSni.isNotEmpty()) put("SNIServerNames", JSONArray(customSni))
            }
            config.put("FrontedMeekCDNScanSpec", spec)
        }
    }

    private fun cdnOverride(
        id: String,
        matchProvider: JSONArray?,
        matchDial: JSONArray?,
        dialAddress: String,
        sni: String,
        verifyNames: JSONArray,
        alpn: JSONArray,
    ): JSONObject = JSONObject().apply {
        put("OverrideID", id)
        matchProvider?.let { put("MatchFrontingProviderIDRegexes", it) }
        matchDial?.let { put("MatchDialAddressRegexes", it) }
        put("DialAddresses", JSONArray(listOf(dialAddress)))
        put("SNIServerName", sni)
        put("VerifyServerNames", verifyNames)
        put("ALPNProtocols", alpn)
        put("TLSProfile", "Chrome-83")
    }

    private fun cdnEdgeOverride(
        id: String,
        ipAddress: String,
        customSni: String,
    ): JSONObject {
        val sniServerName = customSni.ifEmpty { ipAddress }
        val verify = JSONArray()
        val added = HashSet<String>()
        fun addUnique(v: String) {
            if (v.isNotEmpty() && added.add(v)) verify.put(v)
        }
        addUnique(sniServerName)
        addUnique(ipAddress)
        CoreConfig.CDN_DEFAULT_VERIFY_NAMES.forEach { addUnique(it) }
        return cdnOverride(
            id = id,
            matchProvider = null,
            matchDial = JSONArray(listOf(".*")),
            dialAddress = ipAddress,
            sni = sniServerName,
            verifyNames = verify,
            alpn = JSONArray(listOf("http/1.1")),
        )
    }

    private fun buildPsiphonConfig(): String {
        // In VPN mode: fixed 1819, so the TUN can be pre-created before Psiphon
        // starts. In proxy mode: the port the user typed, because that listener IS
        // the product — it is what they paste into Telegram.
        val socksPort = if (CoreConfig.proxyOnly(this)) {
            CoreConfig.proxyListenPort(this)
        } else {
            CoreConfig.SOCKS_PORT
        }
        val config = org.json.JSONObject().apply {
            put("PropagationChannelId", "FFFFFFFFFFFFFFFF")
            put("SponsorId", "1111111111111111")
            put("EgressRegion", "")
            put("EstablishTunnelTimeoutSeconds", 120)
            put("DataDirectory", filesDir.absolutePath)
            put("ClientVersion", "1")
            put("TunnelProtocol", "")
            put("RemoteServerListURL", "")
            put("LocalSocksProxyPort", socksPort)
            // --- LAN sharing, opt-in ---
            //
            // "any" is psiphon-tunnel-core's own spelling for 0.0.0.0 (config.go:
            // "If 'any' is provided then use 0.0.0.0"), so no socket surgery is
            // needed on our side. The HTTP proxy is only bound when sharing is on:
            // Windows takes an HTTP proxy system-wide while SOCKS has to be set per
            // application, so a shared tunnel needs both, but an unshared one has no
            // use for a second listener and should not open one.
            //
            // With sharing off, neither key is written at all — the Go default is
            // 127.0.0.1 and no HTTP proxy, which is exactly the previous behaviour.
            if (CoreConfig.lanSharingEnabled(this@GuardVpnService)) {
                put("ListenInterface", "any")
                put("LocalHttpProxyPort", CoreConfig.HTTP_PROXY_PORT)
            }
            put("RemoteServerListSignaturePublicKey", "MIICIDANBgkqhkiG9w0BAQEFAAOCAg0AMIICCAKCAgEAt7Ls+/39r+T6zNW7GiVpJfzq/xvL9SBH5rIFnk0RXYEYavax3WS6HOD35eTAqn8AniOwiH+DOkvgSKF2caqk/y1dfq47Pdymtwzp9ikpB1C5OfAysXzBiwVJlCdajBKvBZDerV1cMvRzCKvKwRmvDmHgphQQ7WfXIGbRbmmk6opMBh3roE42KcotLFtqp0RRwLtcBRNtCdsrVsjiI1Lqz/lH+T61sGjSjQ3CHMuZYSQJZo/KrvzgQXpkaCTdbObxHqb6/+i1qaVOfEsvjoiyzTxJADvSytVtcTjijhPEV6XskJVHE1Zgl+7rATr/pDQkw6DPCNBS1+Y6fy7GstZALQXwEDN/qhQI9kWkHijT8ns+i1vGg00Mk/6J75arLhqcodWsdeG/M/moWgqQAnlZAGVtJI1OgeF5fsPpXu4kctOfuZlGjVZXQNW34aOzm8r8S0eVZitPlbhcPiR4gT/aSMz/wd8lZlzZYsje/Jr8u/YtlwjjreZrGRmG8KMOzukV3lLmMppXFMvl4bxv6YFEmIuTsOhbLTwFgh7KYNjodLj/LsqRVfwz31PgWQFTEPICV7GCvgVlPRxnofqKSjgTWI4mxDhBpVcATvaoBl1L/6WLbFvBsoAUBItWwctO2xalKxF5szhGm8lccoc5MZr8kfE0uxMgsxz4er68iCID+rsCAQM=")
            put("ServerEntrySignaturePublicKey", "sHuUVTWaRyh5pZwy4UguSgkwmBe0EHtJJkoF5WrxmvA=")
            put("ExchangeObfuscationKey", "DpXzloJk1Hw6aSzmKKky0xcahsEHubch81Mi6K0XMlU=")
            // Required for onBytesTransferred() to ever fire. Psiphon suppresses
            // the BytesTransferred notice unless this is set, and in VPN mode
            // Psiphon's counters are the ONLY traffic source now that the Rust
            // core is out of the data path — without it the notification stays
            // stuck on "Connecting..." forever and data usage reads 0.
            put("EmitBytesTransferred", true)
            // --- Anti-censorship tuning for restrictive ISPs (e.g. Hamrah-e-Aval) ---
            // Tell Psiphon the user is in Iran so Iran-specific Tactics (protocol
            // selection, padding, server prioritization) are downloaded and applied.
            put("DeviceRegion", "IR")
            // More concurrent connection attempts = higher probability of finding
            // a server/protocol that survives DPI on restrictive networks.
            put("ConnectionWorkerPoolSize", 12)
            // Emit detailed diagnostic notices so we can see exactly which
            // protocols/servers fail on which carriers.
            put("EmitDiagnosticNotices", true)
            // --- Give Psiphon a resolver the operator does not intercept ---
            //
            // See [PSIPHON_ALTERNATE_DNS] for the field evidence. Three keys, and
            // each one is load-bearing:
            //
            //  * PreferredAlternateServers, not AlternateServers: upstream only
            //    consults the plain Alternate list when the system server list is
            //    EMPTY, and on Android it never is — GetDNSServers returns the
            //    resolvers we set on the TUN. Only the Preferred list is allowed
            //    to go first while system servers exist.
            //  * Probability 1.0, because the default is 0.0. The Preferred list
            //    is selected by a weighted coin flip, so without this the list is
            //    configured and then almost never used.
            //  * AttemptsPerPreferredServer 2 (default 1): one lost UDP packet on
            //    a mobile link would otherwise drop us straight back to the
            //    hijacked system resolver.
            //
            // Not a hard override: the system resolvers stay in the list behind
            // these, so a network with honest DNS still resolves normally if the
            // alternate ports are the ones being blocked.
            if (!chainMode) {
                put("DNSResolverPreferredAlternateServers", JSONArray(PSIPHON_ALTERNATE_DNS))
                put("DNSResolverPreferAlternateServerProbability", 1.0)
                put("DNSResolverAttemptsPerPreferredServer", 2)
                put("DNSResolverRequestTimeoutMilliseconds", 2000)
            }
            // Psiphon-over-WARP: dial out through the outer leg's SOCKS listener, so
            // every Psiphon connection leaves inside the verified outer tunnel.
            if (chainMode) {
                put(
                    "UpstreamProxyURL",
                    "socks5://127.0.0.1:${CoreConfig.CHAIN_SOCKS_PORT}",
                )
                put("UpstreamProxyAllowAllServerEntrySources", true)
            }
            // Note: "DisableNetworkManager" was tried here and is a no-op — the
            // key does not exist in libgojni.so (verified with strings). Psiphon's
            // NetworkMonitor still restarts the tunnel when tun0 appears. That is
            // survivable now: tun2socks holds the TUN fd and the SOCKS port is
            // fixed, so a rotation only kills in-flight upstream sockets and lwIP
            // resets those flows individually instead of dropping the interface.
        }

        // Apply the current rung of the escalation ladder. Each rung overrides
        // protocol selection and worker-pool sizing on top of the base config,
        // and owns the establish timeout so a dead rung is abandoned quickly
        // instead of burning the full two minutes.
        val strategy = activeLadder.getOrNull(ladderIndex)
        if (strategy != null) {
            strategy.configure(config)
            config.put("EstablishTunnelTimeoutSeconds", strategy.timeoutSeconds)
            ConnectionLog.record(
                "Strategy ${ladderIndex + 1}/${activeLadder.size} " +
                    "(${strategy.name}): ${strategy.label} — ${strategy.timeoutSeconds}s budget"
            )
        }

        // CDN Fronting mode (MSN-GUARD v3.5): restricts plain Psiphon to CDN-fronted
        // protocols and injects Fastly (pypi.org) + Akamai edge overrides.
        // MUST NOT override chained PoW mode (`chainMode == true`), where Psiphon
        // dials through WARP's local SOCKS5 listener and requires PROTOCOLS_CHAINABLE (TCP).
        if (!chainMode && CoreConfig.isCdnFronting(this)) {
            config.put("LimitTunnelProtocols", JSONArray(PROTOCOLS_CDN_FRONTING))
            config.remove("InitialLimitTunnelProtocols")
            config.remove("InitialLimitTunnelProtocolsCandidateCount")
            applyCdnFronting(config)
            ConnectionLog.record("Psiphon: CDN Fronting mode active (Fastly + Akamai edge overrides)")
        }

        // The preferred-country attempt, in front of the ladder and only once.
        //
        // Applied AFTER the rung so it owns the establish timeout: the rung's own
        // budget (up to 75s) is sized for searching a hostile carrier, and spending
        // that on a country preference would make a wrong choice cost more than the
        // whole ladder. A short budget is also the honest one — if the preferred
        // country is reachable at all it answers quickly, because the filter has
        // already removed everything else.
        val preferredRegion = if (regionPhase) CoreConfig.egressRegion(this) else null
        if (preferredRegion != null) {
            config.put("EgressRegion", preferredRegion)
            config.put("EstablishTunnelTimeoutSeconds", REGION_PHASE_TIMEOUT_SECONDS)
            // Drop the rung's protocol ordering for this one attempt.
            //
            // Not a detail — it is what makes the feature usable. Rung A prefers
            // FRONTED-MEEK, and only 5 of the 430 embedded entries advertise it, all
            // of them US/GB. Since the remembered rung is A on any operator where
            // fronting is the only thing that works, keeping its preference would
            // pair "only fronted servers" with "only German servers" and match
            // nothing at all — so a German preference would fail its 25s every
            // single time, on exactly the operators where the user is most likely
            // to have set one. Widening to Psiphon's full set asks the honest
            // question instead: is *anything* in this country reachable?
            //
            // The chained branch below still narrows to TCP-only afterwards, which
            // is a hard requirement of a SOCKS5 upstream rather than a preference.
            config.remove("InitialLimitTunnelProtocols")
            config.remove("InitialLimitTunnelProtocolsCandidateCount")
            // Rung A now also pins a HARD fronted-only limit, and that would
            // survive the two removals above — pairing "only fronted servers"
            // with "only this country's servers" and matching nothing, which is
            // the exact failure this widening exists to prevent.
            config.remove("LimitTunnelProtocols")
            ConnectionLog.record(
                "Preferred country ${PsiphonRegions.name(preferredRegion)} " +
                    "($preferredRegion), all protocols — ${REGION_PHASE_TIMEOUT_SECONDS}s before the ladder"
            )
        }


        // Applied AFTER the rung, so no rung can widen it back. This is a hard
        // limit, unlike the rungs' InitialLimitTunnelProtocols preference, because
        // a preference lapses once the candidate budget is spent and Psiphon then
        // reverts to its full set — including the UDP protocols a SOCKS5 upstream
        // cannot carry.
        if (chainMode) {
            val hardChainProtocols = PROTOCOLS_CHAINABLE
            config.put("LimitTunnelProtocols", JSONArray(hardChainProtocols))
            val preference = config.optJSONArray("InitialLimitTunnelProtocols")
            if (preference != null) {
                val chainable = (0 until preference.length())
                    .map(preference::getString)
                    .filter(hardChainProtocols::contains)
                if (chainable.isEmpty()) {
                    config.remove("InitialLimitTunnelProtocols")
                    config.remove("InitialLimitTunnelProtocolsCandidateCount")
                } else {
                    config.put("InitialLimitTunnelProtocols", JSONArray(chainable))
                }
            }

            // In-proxy off explicitly: rung C is already filtered out of
            // activeLadder, but the base config must not leave the door open.
            config.put("InproxyEnabled", false)
            config.put("InproxyAllowClient", false)
            ConnectionLog.record("Chain: TCP-only protocols enabled over WARP")
        }
        // Stated once per attempt so a support log proves the resolver was in
        // play. Without it, a future "IP is bogon" log would be impossible to
        // tell apart from a build that predates this.
        ConnectionLog.record(
            "Psiphon DNS: ${PSIPHON_ALTERNATE_DNS.size} public resolvers on " +
                "non-standard ports preferred over the operator's"
        )
        return config.toString()
    }

    private fun startPsiphonTunnel() {
        try {
            // Clear evidence from any previous rung: attribution must reflect this
            // attempt only, otherwise a protocol notice from a failed rung would
            // be credited to whichever rung eventually connects.
            activeTunnelProtocol = ""
            inproxyInUse = false
            val tunnel = PsiphonTunnel.newPsiphonTunnel(this)
            // Always SOCKS mode — in VPN mode we bridge TUN→SOCKS ourselves.
            tunnel.setVpnMode(false)
            psiphonTunnel = tunnel
            // Stamped so this controller's callbacks can be told from an older
            // controller's. See [psiphonGeneration].
            psiphonGeneration = sessionGeneration
            psiphonConfigJson = buildPsiphonConfig()

            // Load hex-encoded server entries from assets
            val serverEntries = try {
                assets.open("server_entries.txt").bufferedReader().readText().trim()
            } catch (e: Exception) {
                ConnectionLog.record("No server_entries.txt in assets: ${e.message}")
                ""
            }
            // Point Go's crypto/x509 inside libgojni.so at Android's live CA root dir
            // (/apex/com.android.conscrypt/cacerts on Android 14+, falling back to
            // /system/etc/security/cacerts or an exported AndroidCAStore bundle).
            AndroidCaCerts.applyToCurrentProcess(this)
            // Fire-and-forget: Psiphon connects asynchronously.
            // onListeningSocksProxyPort() saves the port.
            // onConnected() starts the Rust core to bridge TUN → SOCKS.
            tunnel.startTunneling(serverEntries)
            ConnectionLog.record("Psiphon tunnel starting...")
            armLadderTimer()
        } catch (e: Exception) {
            ConnectionLog.record("Psiphon start failed: ${e.message}")
            activeSocksPort = 0
            // Nothing is armed at this point — the exception happened before
            // armLadderTimer(), so no watchdog and no onExiting() will ever fire.
            // Without stopping here the service sits on "Connecting…" forever with
            // a live TUN and no tunnel behind it.
            failAndStop(e.message ?: "Psiphon could not start")
        }
    }

    /**
     * Arm the watchdog for the current rung.
     *
     * Psiphon's own EstablishTunnelTimeout fires inside the Go core and shuts the
     * controller down without telling us which rung failed, so we keep our own
     * timer with a small grace period on top. Whichever fires first, the effect
     * is the same: [escalateLadder] moves to the next rung.
     */
    private fun armLadderTimer() {
        val strategy = activeLadder.getOrNull(ladderIndex) ?: return
        cancelLadderTimer()
        ladderActive.set(true)
        // +8s grace so Psiphon's internal timeout and teardown land first; racing
        // it would restart the tunnel while the old controller is still stopping.
        //
        // During the preferred-country attempt the budget is the region phase's,
        // not the rung's: buildPsiphonConfig() overrode EstablishTunnelTimeout for
        // that attempt, so watching the rung's longer budget would leave the user
        // on a filtered candidate pool long after Psiphon had already given up.
        val seconds = if (regionPhase && CoreConfig.egressRegion(this) != null) {
            REGION_PHASE_TIMEOUT_SECONDS
        } else {
            strategy.timeoutSeconds
        }
        val budget = seconds.toLong() + 8L
        ladderTimer = try {
            ladderScheduler.schedule({
                if (ladderActive.get() && !psiphonVpnActivated) escalateLadder()
            }, budget, TimeUnit.SECONDS)
        } catch (e: Exception) {
            Log.w(LOG_TAG, "Failed to schedule ladder timer: ${e.message}")
            null
        }
    }


    /**
     * Decide whether this connect starts with the preferred-country attempt.
     *
     * Called once per connect, before the first [startPsiphonTunnel].
     *
     * Chained runs only. A plain Psiphon connect always lets Psiphon pick whichever
     * server answers first, which is both the fastest path and the behaviour that
     * predates this feature — so the country preference must not leak into it. The
     * flag is written unconditionally (not just when chained) precisely so that a
     * plain connect following a chained one cannot inherit a stale `true` and start
     * against a filtered candidate pool.
     */
    private fun armRegionPhase() {
        val region = if (chainMode) CoreConfig.egressRegion(this) else null
        regionPhase = region != null
        regionPhaseTried = region.orEmpty()
        if (region != null) {
            ConnectionLog.record(
                "Preferred country: ${PsiphonRegions.name(region)} ($region), " +
                    "then all countries if it does not connect"
            )
        }
    }

    private fun cancelLadderTimer() {
        ladderTimer?.cancel(false)
        ladderTimer = null
    }

    /**
     * Defer winner attribution until Psiphon has reported the live protocol.
     *
     * Ordering in the real logs, both carriers, is always:
     *
     *     Psiphon connected — upstream tunnel ready   <- onConnected()
     *     Tunnels: {"count":1}
     *     ActiveTunnel: {"protocol":"FRONTED-MEEK-HTTP-OSSH"}   <- the evidence
     *
     * so reading the protocol inside onConnected() always saw an empty string
     * and fell through to "keep the active rung". That is precisely the wrong
     * answer in the interesting cases: Hamrah-e-Aval was credited to A while
     * rung A was active only by luck, and SamanTel was credited to C purely on a
     * background broker notice while the tunnel was direct QUIC-OSSH.
     *
     * A short delay is enough — the notice follows within milliseconds — and the
     * whole thing is best-effort: if nothing arrives we keep the active rung,
     * which is the old behaviour.
     */
    private fun scheduleLadderAttribution() {
        if (!attributionPending.compareAndSet(false, true)) return
        val rungAtConnect = ladderIndex
        try {
            ladderScheduler.schedule({
                attributionPending.set(false)
                if (!stopRequested.get()) recordLadderWinner(rungAtConnect)
            }, 2, TimeUnit.SECONDS)
        } catch (e: Exception) {
            attributionPending.set(false)
            Log.w(LOG_TAG, "Failed to schedule ladder attribution: ${e.message}")
        }
    }

    /**
     * Persist the rung that genuinely produced the tunnel.
     *
     * Attribution is by *evidence*, in order of how conclusive it is:
     *
     *  1. An in-proxy broker was selected -> rung C, whatever protocol rode on
     *     top. SamanTel connected with plain "OSSH" but the log also showed
     *     "inproxy: selected broker", so protocol alone would have mislabelled it.
     *  2. The live ActiveTunnel protocol matches exactly one rung's preferred
     *     list -> that rung. Hamrah-e-Aval ended on FRONTED-MEEK-OSSH, which is
     *     rung A's signature.
     *  3. The protocol appears in several rungs' lists (FRONTED-MEEK-OSSH is in
     *     all three) -> keep the rung that was active, since it is consistent
     *     with the evidence and switching on ambiguity would just add churn.
     *  4. No protocol notice arrived at all -> keep the active rung.
     *
     * Getting this right matters because the stored value decides where the next
     * connect *starts*: a wrong entry costs the user a full rung timeout before
     * the ladder stumbles onto the path that already worked on their carrier.
     */
    private fun recordLadderWinner(rungAtConnect: Int) {
        val protocol = activeTunnelProtocol
        // Indices are into activeLadder, which is the list ladderIndex walks and
        // the list the stored value is read back against. In chained mode rung C
        // is not in it, so `inproxyRung` is -1 there and every in-proxy branch
        // below is correctly unreachable.
        val ladder = activeLadder
        val inproxyRung = ladder.indexOfFirst { it.name == "C" }

        val (winnerIndex, reason) = when {
            // The protocol name is the strongest signal available. An INPROXY-*
            // tunnel is unambiguously the peer-relay rung.
            protocol.startsWith("INPROXY") && inproxyRung >= 0 ->
                inproxyRung to "in-proxy protocol $protocol"

            protocol.isNotBlank() -> {
                val matches = ladder.indices.filter { i ->
                    ladder[i].preferredProtocols.contains(protocol)
                }
                when {
                    matches.size == 1 -> matches[0] to "protocol $protocol is unique to this strategy"
                    matches.contains(rungAtConnect) -> rungAtConnect to "protocol $protocol consistent with active strategy"
                    matches.isNotEmpty() -> matches[0] to "protocol $protocol best match"
                    else -> rungAtConnect to "protocol $protocol not in any preference list; keeping active strategy"
                }
            }

            // Only fall back to broker evidence when no protocol was reported.
            // "inproxy: selected broker" is NOT proof the tunnel used a peer
            // relay: the SamanTel log shows that notice arriving while the
            // established tunnel was plain direct QUIC-OSSH, because the
            // in-proxy machinery keeps negotiating in the background. Crediting
            // rung C there would have pinned that SIM to the slowest rung (75s)
            // when the direct rung connects in seconds.
            inproxyInUse && inproxyRung >= 0 ->
                inproxyRung to "in-proxy broker in use, no protocol notice"

            else -> rungAtConnect to "no protocol notice; keeping active strategy"
        }

        val winner = ladder.getOrNull(winnerIndex) ?: return
        getSharedPreferences("settings", MODE_PRIVATE).edit()
            .putInt(winningStrategyKey(), winnerIndex)
            // Written together with the index, never separately: the index is only
            // meaningful for the ladder shape that produced it, and
            // rememberedRungIndex() discards it if the two disagree.
            .putString(ladderShapeKey(), ladderSignature())
            .apply()

        val via = if (protocol.isNotBlank()) " via $protocol" else ""
        ConnectionLog.record(
            "Connected$via — crediting strategy ${winner.name} (${winner.label}): $reason"
        )
        if (winnerIndex != rungAtConnect) {
            val active = ladder.getOrNull(rungAtConnect)
            ConnectionLog.record(
                "Note: strategy ${active?.name ?: "?"} was active but ${winner.name} " +
                    "carried the tunnel — next connect will start from ${winner.name}"
            )
        }
    }

    /**
     * The port Psiphon's own listener will bind on the next dial.
     *
     * One function because there are now four places that have to agree with
     * [buildPsiphonConfig]'s `LocalSocksProxyPort`, and three of them used to
     * hardcode [CoreConfig.SOCKS_PORT]. In SOCKS mode that was a lie the moment a
     * rung escalated: the config carried the user's port while every consumer of
     * [activeSocksPort] — the health gate above all — was sent to 1819.
     */
    private fun plannedSocksPort(): Int =
        if (proxyMode) CoreConfig.proxyListenPort(this) else CoreConfig.SOCKS_PORT

    /**
     * Move to the next rung and re-dial, or give up if the ladder is exhausted.
     *
     * The TUN interface is deliberately left up across rungs: it was created
     * before Psiphon started, tun2socks is not running yet (no tunnel ever came
     * up), and rebuilding it would drop the VPN permission dialog state. Only
     * the Psiphon controller is torn down and restarted with the next config.
     */
    private fun escalateLadder() {
        if (stopRequested.get()) return
        if (!ladderActive.compareAndSet(true, false)) return
        cancelLadderTimer()

        val ladder = activeLadder

        // The preferred country failed. Drop the region filter and hand over to the
        // ladder *at the same rung*, without counting an attempt: the rung was never
        // given a fair try, it ran against one country's servers only. Counting it
        // would silently shorten the ladder by one every time a country is pinned.
        if (regionPhase) {
            regionPhase = false
            val region = regionPhaseTried
            ConnectionLog.record(
                "Preferred country ${PsiphonRegions.name(region)} did not connect — " +
                    "continuing with all countries from strategy ${ladder.getOrNull(ladderIndex)?.name ?: "?"}"
            )
            sendStatus(STATUS_CONNECTING, "Trying all countries…")
            try {
                worker.execute {
                    if (stopRequested.get()) return@execute
                    try { psiphonTunnel?.stop() } catch (_: Exception) {}
                    psiphonTunnel = null
                    activeSocksPort = plannedSocksPort()
                    try { Thread.sleep(1200) } catch (_: InterruptedException) {}
                    if (stopRequested.get()) return@execute
                    startPsiphonTunnel()
                }
            } catch (e: Exception) {
                Log.w(LOG_TAG, "Failed to dispatch escalateLadder on worker: ${e.message}")
            }
            return
        }

        val failed = ladder.getOrNull(ladderIndex)
        ladderAttempts += 1


        // Wrap around instead of walking off the end. Because a successful rung is
        // remembered and reused first, the ladder can start anywhere — so "done"
        // means every rung has had a turn, not that the index hit the last slot.
        if (ladderAttempts >= ladder.size) {
            ConnectionLog.record(
                "All ${ladder.size} strategies exhausted — carrier is blocking every available path"
            )
            ladderIndex = 0
            ladderAttempts = 0
            regionPhase = false
            // Deliberately the same generic failure whether chained or not: the
            // user asked for one message, and a chained-specific string would only
            // suggest the chain itself was at fault when the carrier is.
            failAndStop("Could not connect on this carrier. Try Wi-Fi or another SIM.")
            return
        }

        ladderIndex = (ladderIndex + 1) % ladder.size
        val next = ladder[ladderIndex]
        ConnectionLog.record(
            "Strategy ${failed?.name ?: "?"} timed out — escalating to ${next.name}: ${next.label}"
        )
        sendStatus(STATUS_CONNECTING, "Trying ${next.label}...")

        try {
            worker.execute {
                if (stopRequested.get()) return@execute
                // Tear down only the Psiphon controller. The TUN stays up.
                try { psiphonTunnel?.stop() } catch (_: Exception) {}
                psiphonTunnel = null
                activeSocksPort = plannedSocksPort()
                try { Thread.sleep(1200) } catch (_: InterruptedException) {}
                if (stopRequested.get()) return@execute
                startPsiphonTunnel()
            }
        } catch (e: Exception) {
            Log.w(LOG_TAG, "Failed to dispatch escalateLadder on worker: ${e.message}")
        }
    }

    /**
     * Take protocol selection back from Psiphon's remote tactics.
     *
     * The field log from Iran proved the rung's protocol list was being ignored:
     * rung A asked for the three FRONTED-MEEK protocols, and Psiphon's own
     * `CandidateServers` notice reported
     * `initialLimitTunnelProtocols: [INPROXY-WEBRTC-*]` instead, followed by
     * `in-proxy protocol selection forced` and 228 WebRTC dials that had no hope
     * on a network where UDP is dead.
     *
     * That is not a bug in our config — it is precedence. `Config.SetParameters`
     * passes `[configParameters, tacticsParameters]` to `Parameters.Set`, and
     * `getAppliedValue` walks that list **backwards**, so the remotely delivered
     * tactics value wins over anything the app set. Psiphon changed its Iran
     * tactics to force in-proxy, and every rung of our ladder silently became the
     * same in-proxy rung. It is also why the ladder felt useless: three rungs, one
     * effective behaviour.
     *
     * `DisableTactics` is the only lever that restores our own ordering, because
     * it stops the tactics request and the stored-tactics load entirely. It is
     * applied per rung, not globally:
     *
     *  - rung A (fronted) sets it — the fronting domains live in the embedded
     *    server entries, so this rung needs nothing from tactics.
     *  - rung C (in-proxy) must NOT set it — broker specs arrive via tactics, and
     *    without them the peer-relay rung cannot dial at all.
     *
     * Cost: rung A loses remote tuning it was not benefiting from anyway. Benefit:
     * the 5 fronted server entries actually get dialled, which is the only path
     * that has ever worked on Hamrah-e-Aval.
     */
    private fun applyTacticsOverride(config: JSONObject) {
        // Chained runs are left exactly as they were. Psiphon rides inside WARP
        // there, its tactics request goes out over a working tunnel, and the user
        // reports the chain connecting on the first try — so there is nothing to
        // fix and no reason to change a path that works. Rung C is filtered out of
        // the chained ladder anyway, so forced in-proxy cannot strand it either.
        if (chainMode) return
        config.put("DisableTactics", true)
        // With tactics off there are no broker specs, so in-proxy is dead weight
        // here: it would still consume worker slots on WebRTC/ICE that cannot
        // complete. Rung C is where the peer relay gets its turn, with tactics on.
        config.put("InproxyEnabled", false)
        config.put("InproxyAllowClient", false)
        ConnectionLog.record(
            "Tactics disabled for this rung — using the app's own protocol order"
        )
    }

    /**
     * Report a terminal failure and actually stop.
     *
     * Every path that reaches this used to call `sendStatus(STATUS_FAILED, …)` and
     * return, which told the UI the truth but left the service running with a
     * live TUN and the placeholder "Connecting…" notification. On a Psiphon run
     * the TUN is created *before* Psiphon starts, so that state is not merely
     * cosmetic: the device has a default route into a tunnel with nothing on the
     * other end, i.e. no internet, and no visible sign the app has given up. That
     * is exactly what was reported from the field.
     *
     * The kill switch is deliberately not consulted here BY DEFAULT. These are
     * failures to ever establish, not a tunnel dropping under a user who asked to
     * stay protected — blocking all traffic after a failed connect would leave the
     * device offline with no explanation. [sealOnDrop] is the one exception, passed
     * only by the chain's committed-rung death: that is a genuine drop of a session
     * that was carrying traffic, and it is the only such drop that never reaches
     * [onTunnelLost].
     */
    private fun failAndStop(detail: String, sealOnDrop: Boolean = false) {
        // Decided BEFORE the teardown, on two signals that both stop being readable
        // once stopTunnel() has run:
        //
        //  * killSwitchArmed() reads `proxyMode`, which stopTunnel() clears.
        //  * Tun2SocksManager.isRunning is what separates a drop from a failed
        //    connect here. NOT `connected`: startTunnel() sets that on the way IN
        //    (its opening compareAndSet), so it is true throughout a failed connect
        //    too and would seal the device after one — exactly what the paragraph
        //    above forbids. tun2socks routing means the inner leg really was
        //    carrying the device's traffic.
        val armed = sealOnDrop && killSwitchArmed() && TunEngineManager.isRunningAny
        // A seal that is ALREADY up has to outlive this failure as well, and that
        // decision has to be made here for the same reason: it reads the preference
        // and it decides whether stopTunnel may end the service. See the block below
        // for why ending it would leak.
        val keepSeal = killSwitchSealed.get() && !userInitiatedStop.get() && killSwitchArmed()
        // FAILED is withheld when the switch is about to seal AND a retry is coming:
        // the dial would flash red and then immediately go back to "Reconnecting…",
        // and scheduleAutoReconnect's own CONNECTING is the honest report there. The
        // sealed branches below send their own terminal status when no retry is due.
        val sealing = armed || keepSeal
        if (!(sealing && willAutoReconnect())) {
            sendStatus(STATUS_FAILED, detail)
        }
        connected.set(false)
        // A pause is neither a drop nor a failure, and the chain's bare
        // outer-leg thread reaches here when the rung it was running is torn
        // down by the pause itself. Left to fall through, this method ends the
        // service — which is the whole behaviour a pause must not have.
        if (paused.get()) {
            ConnectionLog.record("Paused; the chain's outer-leg failure is ignored")
            return
        }
        val wasEstablished = sessionEstablished.get()
        // In auto-reconnect (not sealed, not quick-reconnect): keep the service
        // alive and schedule another attempt ONLY if a real session was previously
        // established (or we are already inside a recovery loop). A brand-new
        // connect that exhausted its whole ladder without ever connecting must
        // stop and report the actual error rather than looping "reconnecting…"
        // forever.
        val shouldRetry = willAutoReconnect() && (wasEstablished || keepSeal || reconnectAttempts > 0)
        // Keeping the service alive is a precondition of the seal and of auto-reconnect:
        // stopSelf() releases the blocking TUN's fd and tears down the service, which
        // destroys schedulers and kills any scheduled retry or reconnect.
        val keepService = sealing || shouldRetry || reconnectRequested.get()
        stopTunnel(notify = false, teardownService = !keepService)
        // A quick reconnect owns the service: Psiphon, Tor, SHARD and the chain all
        // report a mid-teardown failure through here, and killing the service would
        // strand the restart the user just asked for — the same defect the native
        // core's finally block had. The restart will report its own outcome.
        //
        // The latch is CONSUMED, not just read: if the restart itself is what failed,
        // a second failure must be free to end the service normally instead of
        // leaving a dead session behind a live notification.
        if (reconnectRequested.compareAndSet(true, false)) {
            ConnectionLog.record("Failure during a quick reconnect; service kept alive")
            return
        }
        // The seal goes up AFTER the teardown, never before, or stopTunnel's own
        // `tun?.close()` would close the blocking TUN we just built. `armed` was
        // decided above, while proxyMode and tun2socks still described the dead
        // session.
        if (sealWithKillSwitch(armed)) {
            // Same as the already-sealed branch below: seal, then keep trying, so the
            // outage ends on its own if the network comes back.
            if (willAutoReconnect()) {
                scheduleAutoReconnect(detail)
            } else {
                sendStatus(STATUS_FAILED, "Kill switch active — tunnel dropped")
            }
            return
        }
        // A seal that is ALREADY up owns the service, and this is the path that used
        // to release it: the drop sealed the device, auto-reconnect re-dialled, the
        // retry failed, and the failure ended the service — which closes the
        // blocking TUN's fd and hands traffic straight back to the carrier. That is
        // the leak [killSwitchSealed] was latched for, so it is finally read here.
        // stopTunnel above closed the fd, hence the rebuild rather than a bare
        // return.
        //
        // Two exits from the seal, and both are the user's own instruction:
        // [userInitiatedStop] (Disconnect, or the system revoking consent) and the
        // preference itself, re-read so turning the switch off mid-outage frees the
        // device on the next attempt instead of at the next reboot. Only the
        // preference half of [killSwitchArmed] still means anything at this point —
        // stopTunnel above cleared `proxyMode` — and that is fine, because the latch
        // could only have been set by a VPN-mode drop in the first place.
        if (keepSeal) {
            ConnectionLog.record("Reconnect attempt failed; the kill switch stays sealed")
            rebuildKillSwitchVpn()
            // Keep trying behind the seal. Without this the device stayed blocked
            // with nothing left to un-block it: failAndStop schedules no retry of its
            // own, so a sealed outage would last until the user opened the app. The
            // backoff tops out at 120s and repeats, which is exactly the overnight
            // case the switch and auto-reconnect are both on for.
            if (willAutoReconnect()) {
                scheduleAutoReconnect(detail)
            } else {
                sendStatus(STATUS_FAILED, "Kill switch active — $detail")
            }
            return
        }
        // In auto-reconnect (not sealed, not quick-reconnect): keep the service
        // alive and schedule another attempt only for a dropped session.
        if (shouldRetry) {
            ConnectionLog.record("Auto-reconnect attempt failed; scheduling next retry")
            scheduleAutoReconnect(detail)
            return
        }
        stopForeground(STOP_FOREGROUND_REMOVE)
        stopSelf()
    }

    private fun stopPsiphonTunnel() {
        // PsiphonTunnel.stop() blocks until the Go controller has fully unwound,
        // which during establishing means waiting on in-flight dials. stopTunnel()
        // is reached from onStartCommand() on the main thread, so doing that here
        // synchronously froze the UI — which is what made a mid-connect cancel
        // look like it did nothing. Detach the reference synchronously (so
        // nothing else can use it) and let the blocking stop happen off-thread.
        val tunnel = psiphonTunnel ?: return
        psiphonTunnel = null
        Thread({
            try { tunnel.stop() } catch (_: Exception) {}
        }, "psiphon-stop").start()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        when (intent?.action) {
            ACTION_CONNECT -> intent.getStringExtra(EXTRA_CONFIG)?.let { config ->
                // A fresh user-initiated connect clears both the "user switched it
                // off" latch and the backoff counter, so a manual retry always
                // starts from the first, shortest delay.
                userInitiatedStop.set(false)
                // The seal is over too: this connect either replaces the blocking TUN
                // with a working tunnel or fails on its own terms. Left set, a failed
                // manual retry would be treated as "still sealed from the old drop".
                killSwitchSealed.set(false)
                reconnectAttempts = 0
                // Transport switch: a live session owns the `connected` latch and
                // startTunnel would silently no-op against it, leaving the OLD
                // transport running while the UI says the new one is connecting.
                // Stop the current session first — the single-thread worker
                // serialises teardown before the new session's start — and keep
                // the service alive (teardownService=false) since it is about to
                // own a fresh tunnel.
                if (connected.get()) {
                    stopTunnel(notify = false, teardownService = false)
                }
                startTunnel(config)
            }
            ACTION_DISCONNECT -> {
                paused.set(false)
                // The one place that means "the user wants this off". Auto-reconnect
                // reads this latch and stays out of the way.
                userInitiatedStop.set(true)
                // Clears the reconnect latch too, or a Reconnect that never came back
                // up would leave the service un-stoppable: every teardown path reads
                // the latch and declines to end the service while it is set.
                reconnectRequested.set(false)
                // And the seal: Disconnect must take the blocking TUN down with the
                // session. Left latched, failAndStop would rebuild it on the way out
                // and the device would stay sealed after the user asked to stop.
                killSwitchSealed.set(false)
                cancelAutoReconnect()
                stopTunnel(teardownService = !intent.getBooleanExtra(EXTRA_KEEP_SERVICE, false))
            }
            ACTION_PAUSE -> {
                paused.set(true)
                ConnectionLog.record("Pause requested — tunnel down, notification kept")
                stopTunnel(notify = false, teardownService = false)
                repostNotification()
            }
            ACTION_RECONNECT -> {
                val config = storedConfig
                if (config != null && (connected.get() || paused.get())) {
                    val wasPaused = paused.getAndSet(false)
                    ConnectionLog.record(
                        if (connected.get()) "Quick reconnect requested"
                        else "Reconnect requested after pause"
                    )
                    if (wasPaused || !connected.get()) {
                        userInitiatedStop.set(false)
                        killSwitchSealed.set(false)
                        reconnectAttempts = 0
                        startTunnel(config)
                    } else {
                        // Latched BEFORE the teardown, because the teardown is what races
                        // us. On MASQUE/WireGuard/WoW the core runs inside worker.execute
                        // and its `finally` ends the service; on every path a failure
                        // lands in failAndStop, which does the same. Both now read this
                        // flag and leave the service alive for the restart below.
                        reconnectRequested.set(true)
                        // NOT userInitiatedStop: that latch means "stay off", and it
                        // would make the restart's own auto-reconnect refuse to fire.
                        stopTunnel(notify = false, teardownService = false)
                    // Off the worker on purpose. `worker` is single-threaded and the
                    // native core occupies it for the whole session, so a task queued
                    // here would not run until the core had exited — which is the
                    // very thing we are waiting for, and on the SOCKS-mode paths it
                    // can be seconds. ladderScheduler is idle while connected.
                    try {
                        ladderScheduler.schedule({
                            try {
                                var waited = 0
                                while ((NativeCore.isRunning() || AetherCliProcessManager.isRunning || connected.get()) &&
                                    waited < RECONNECT_CORE_WAIT_MS
                                ) {
                                    Thread.sleep(RECONNECT_POLL_MS)
                                    waited += RECONNECT_POLL_MS.toInt()
                                }
                                if (NativeCore.isRunning() || AetherCliProcessManager.isRunning || connected.get()) {
                                    ConnectionLog.record(
                                        "Quick reconnect: the previous session was still shutting down " +
                                            "after ${RECONNECT_CORE_WAIT_MS / 1000}s; not restarting"
                                    )
                                    reconnectRequested.set(false)
                                    sendStatus(STATUS_FAILED, "Reconnect timed out — tap the dial to connect")
                                    return@schedule
                                }
                                if (userInitiatedStop.get()) {
                                    ConnectionLog.record(
                                        "Quick reconnect abandoned: the user disconnected while waiting"
                                    )
                                    reconnectRequested.set(false)
                                    return@schedule
                                }
                                reconnectAttempts = 0
                                startTunnel(config)
                            } catch (e: Exception) {
                                ConnectionLog.record("Quick reconnect failed: ${e.message}")
                                reconnectRequested.set(false)
                            }
                        }, RECONNECT_SETTLE_MS, TimeUnit.MILLISECONDS)
                    } catch (e: Exception) {
                        Log.w(LOG_TAG, "Failed to schedule quick reconnect: ${e.message}")
                        reconnectRequested.set(false)
                    }
                    }
                }
            }
            ACTION_NOTIFICATION_HEALTH -> {
                intent.getStringExtra(EXTRA_NOTIFICATION_IP)?.let { currentVpnIp = it }
                intent.getStringExtra(EXTRA_NOTIFICATION_PING)?.let { currentPing = it }
                // The activity's geolocation lookup is a fallback for transports
                // that cannot name their own exit country (everything except
                // Psiphon, which reports it via onConnectedServerRegion). It must
                // not overwrite a country Psiphon already gave us.
                intent.getStringExtra(EXTRA_NOTIFICATION_COUNTRY)?.takeIf { it.isNotBlank() }
                    ?.let { if (currentCountry.isBlank()) currentCountry = it }
                repostNotification()
            }
        }
        return Service.START_REDELIVER_INTENT
    }

    @Volatile
    private var underlyingNetworkCallback: ConnectivityManager.NetworkCallback? = null

    /**
     * Watches the active non-VPN underlying network (Android 12+ best-matching,
     * Android 8-11 default) and calls [setUnderlyingNetworks] on every Wi-Fi <-> 4G/5G
     * handover so sockets do not stall or appear offline after switching carriers.
     */
    private fun watchUnderlyingNetwork() {
        if (underlyingNetworkCallback != null) return
        val cm = runCatching { getSystemService(ConnectivityManager::class.java) }.getOrNull() ?: return
        val cb = object : ConnectivityManager.NetworkCallback() {
            private var current: android.net.Network? = null

            override fun onAvailable(network: android.net.Network) {
                val caps = runCatching { cm.getNetworkCapabilities(network) }.getOrNull()
                if (caps != null && caps.hasTransport(NetworkCapabilities.TRANSPORT_VPN)) return
                val changed = current != null && current != network
                current = network
                runCatching { setUnderlyingNetworks(arrayOf(network)) }
                if (changed) {
                    ConnectionLog.record("Underlying network switched — rebound VPN routes")
                }
            }

            override fun onLost(network: android.net.Network) {
                if (network != current) return
                current = null
                runCatching { setUnderlyingNetworks(null) }
                ConnectionLog.record("Underlying network lost — awaiting carrier/Wi-Fi recovery")
            }
        }
        runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                val req = NetworkRequest.Builder()
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
                    .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
                    .build()
                cm.registerBestMatchingNetworkCallback(req, cb, android.os.Handler(android.os.Looper.getMainLooper()))
            } else {
                cm.registerDefaultNetworkCallback(cb)
            }
            underlyingNetworkCallback = cb
        }
    }

    private fun stopWatchingUnderlyingNetwork() {
        val cb = underlyingNetworkCallback ?: return
        underlyingNetworkCallback = null
        runCatching {
            getSystemService(ConnectivityManager::class.java)?.unregisterNetworkCallback(cb)
        }
    }

    override fun onCreate() {
        super.onCreate()
        watchUnderlyingNetwork()
        if (NativeAetherBridge.isLoaded) {
            NativeAetherBridge.setSocketProtector { fd -> protectSocket(fd) }
        }
    }

    override fun onDestroy() {
        // The service is going away: no later notification repost may survive
        // it, whatever late async event fires.
        foregroundPosted = false
        stopWatchingUnderlyingNetwork()
        runCatching {
            getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
        }
        cancelAutoReconnect()
        stopTorProgressPolling()
        stopTrafficPolling()
        stopWatchdog()
        stopTunnel(notify = false)
        if (NativeAetherBridge.isLoaded) {
            NativeAetherBridge.cancelPrepare()
            NativeAetherBridge.stop()
            NativeAetherBridge.setSocketProtector(null)
        }
        closePendingTunnel()
        cancelLadderTimer()
        synchronized(this) {
            runCatching { _ladderScheduler?.shutdownNow() }
            _ladderScheduler = null
            runCatching { _worker?.shutdownNow() }
            _worker = null
        }
        super.onDestroy()
    }

    /**
     * Android revoked our VPN permission — another VPN app was started, or the
     * user hit "disconnect" in system settings.
     *
     * Reconnecting here would be wrong twice over: the permission is gone, so a
     * retry cannot succeed, and fighting another VPN app for the tunnel is not
     * this app's decision to make. Treated exactly like a user disconnect.
     */
    override fun onRevoke() {
        ConnectionLog.record("VPN permission revoked by the system")
        userInitiatedStop.set(true)
        // Same reason as ACTION_DISCONNECT: the consent this reconnect would restart
        // into is exactly what was just taken away, so the latch must not survive.
        reconnectRequested.set(false)
        // Nor the seal — the permission it would be rebuilt on is gone, so a rebuild
        // could only fail, and failing there stops the service anyway.
        killSwitchSealed.set(false)
        cancelAutoReconnect()
        if (NativeAetherBridge.isLoaded) {
            NativeAetherBridge.cancelPrepare()
            NativeAetherBridge.stop()
        }
        closePendingTunnel()
        stopTunnel()
        super.onRevoke()
    }

    fun protectSocket(fd: Int): Boolean = runCatching { protect(fd) }.getOrDefault(false)

    override fun onEvent(json: String) {
        ConnectionStepsStore.onNativeEvent(json)
        try {
            val event = JSONObject(json)
            when (event.getString("type")) {
                "status" -> {
                    val status = event.getString("status")
                    val detail = if (event.isNull("detail")) null else event.getString("detail")
                    // In chained mode these events describe the OUTER leg only.
                    //
                    // The core fires mark_ready() the moment WARP is up, which is
                    // long before Psiphon has a tunnel. Forwarding that as
                    // CONNECTED made the UI start its verification gate against
                    // Psiphon's SOCKS port while Psiphon was still establishing:
                    // the field log shows "no active tunnels" at 18:01:49 and the
                    // probe only passing at 18:02:06, i.e. ten attempts and seven
                    // seconds stuck on "Connecting" — and in the second log the
                    // same race hit the probe ceiling and reported Connection
                    // Failed over a perfectly healthy outer tunnel.
                    //
                    // So in chained mode the outer leg never reports CONNECTED.
                    // The chain's CONNECTED comes from onConnected(), once Psiphon
                    // has a tunnel and tun2socks is routing.
                    //
                    // "starting" is swallowed for the same reason: the ladder emits
                    // one per rung it tries, and each would reset the UI to
                    // "Starting" mid-attempt, hiding which transport is being
                    // attempted. raiseOuterLeg() narrates the ladder itself.
                    if (chainMode && (status == STATUS_CONNECTED || status == STATUS_STARTING ||
                            status == STATUS_CONNECTING || status == STATUS_SCANNING)
                    ) {
                        // Only meaningful once a rung has been accepted. While the
                        // ladder is still walking, several rungs can each announce
                        // themselves ready before being rejected. And while the
                        // inner leg (Tor/Psiphon) is bootstrapping or running,
                        // outer-leg reconnect chatter ("MASQUE tunnel ended;
                        // reconnecting...") must NOT overwrite the inner leg's
                        // status and percentage on screen.
                        if (chainOuterCommitted && status == STATUS_CONNECTED) {
                            val inner = if (currentProtocol.contains("TOR")) "Tor" else "Psiphon"
                            ConnectionLog.record("Chain: outer leg is up; waiting for $inner")
                            sendStatus(STATUS_CONNECTING, "Connecting $inner through WARP…")
                        } else if (!detail.isNullOrBlank()) {
                            ConnectionLog.record("Chain outer status ($status): $detail")
                        }
                        return
                    }
                    // A rejected rung's teardown emits DISCONNECTED/FAILED. Before a
                    // rung is accepted that is the ladder working as intended, not
                    // the chain failing, and forwarding it would paint the dial red
                    // between attempts.
                    if (chainMode && !chainOuterCommitted &&
                        (status == STATUS_DISCONNECTED || status == STATUS_FAILED)
                    ) {
                        return
                    }
                    // A core-backed SOCKS session has no other place to latch this.
                    // Psiphon sets it in onConnected(); the VPN path does not need it
                    // because tun2socks liveness carries the session. Here the core's
                    // own CONNECTED is the only signal, and the watchdog refuses to
                    // run until `connected` is true — so without this the tunnel would
                    // never be supervised and a dead listener would sit there looking
                    // fine. Scoped to proxyMode so the shipped whole-device path keeps
                    // exactly the behaviour it has now.
                    if (proxyMode && status == STATUS_CONNECTED) {
                        connected.set(true)
                    }
                    sendStatus(status, detail)
                }
                "traffic" -> {
                    val tx = event.getLong("tx")
                    val rx = event.getLong("rx")
                    // But that reasoning only holds when there IS an inner counter.
                    // Only a Psiphon chain has one. A WoW/WireGuard chain has no
                    // Psiphon leg at all — onBytesTransferred never fires — and
                    // dropping the core's counters here left the UI with no source
                    // whatsoever: trafficRx stayed at zero for the whole session,
                    // so the 18s verification gate saw "Tunnel moved no bytes" on
                    // every connect and tore down a tunnel that was passing data.
                    // Drop the outer counters only when Psiphon is the inner leg.
                    if (chainMode && psiphonChained) return
                    currentTx = tx
                    currentRx = rx
                    updateTrafficNotification(tx, rx)
                }
                // The core measured the exit address from inside the tunnel. This
                // is the authoritative source: the app's own HTTP lookup leaves
                // over the carrier link (we are excluded from our own TUN) and so
                // reports the carrier's IP, not the tunnel's.
                "exit_ip" -> {
                    val ip = event.getString("ip")
                    // In chained mode this is the OUTER leg's exit — a Cloudflare
                    // WARP address — and it is NOT where the device's traffic
                    // leaves. Psiphon's egress is, and the field report caught the
                    // contradiction: the card read Germany (Psiphon's server, per
                    // `ConnectedServerRegion: DE`) while the WARP address behind it
                    // was American. Publishing the outer address would make the
                    // card and the traffic disagree, so it is logged and dropped.
                    //
                    // Belt and braces: the outer leg runs the userspace netstack,
                    // which has no exit probe (only tun::bridge does), so today it
                    // never emits this at all. The guard is here so that adding one
                    // later cannot silently start overwriting the card.
                    if (chainMode) {
                        if (ip.isNotBlank()) {
                            ConnectionLog.record("Chain: outer WARP leg exits at $ip (not the app's exit)")
                        }
                        return
                    }
                    if (ip.isNotBlank()) {
                        currentVpnIp = ip
                        // Survives the UI: the tile can connect with no activity
                        // alive, and this is the session's only measurement.
                        lastExitIp = ip
                        ConnectionLog.record("Tunnel exit $ip")
                        // The country is resolved by the UI from this address; the
                        // core cannot tell one from inside the tunnel.
                        sendExitIp(ip)
                        repostNotification()
                    }
                }
                "log" -> {
                    val message = event.getString("message")
                    ConnectionLog.record(message)
                    if (message.startsWith("Saved clean HTTP/2 address ")) {
                        val address = message.removePrefix("Saved clean HTTP/2 address ").trim().trimEnd('.')
                        if (address.isNotBlank() && CoreConfig.isWarpEndpoint(address)) {
                            getSharedPreferences("settings", MODE_PRIVATE).edit()
                                .putString("clean_h2_peer", address)
                                .apply()
                            CoreConfig.ensureCleanH2Peers(this@GuardVpnService, listOf(address))
                            ConnectionLog.record("Cached clean MASQUE HTTP/2 address for instant connect: $address")
                        }
                    }
                }
            }
        } catch (e: Exception) {
            Log.e(LOG_TAG, "Failed to parse event: $json", e)
        }
    }

    /**
     * Bring up Psiphon-over-WARP: WARP carries the traffic, Psiphon rides inside it.
     *
     * Order is forced by three separate constraints, none of them cosmetic:
     *
     *  1. TUN first, before either tunnel. Psiphon's NetworkMonitor treats tun0
     *     appearing as a network change and restarts the controller, which is the
     *     13-second restart loop the plain Psiphon path already works around.
     *  2. The outer WARP leg next, and we must WAIT for it. Psiphon validates
     *     UpstreamProxyURL by dialling it, so starting Psiphon against a proxy whose
     *     tunnel is not up yet fails the whole rung.
     *  3. tun2socks last, on Psiphon's port, from onConnected() — the same as the
     *     plain path. Only then does device traffic have somewhere to go.
     *
     * The core runs WITHOUT a tun_fd here (NativeCore.startProxy), so it publishes
     * SOCKS on CHAIN_SOCKS_PORT instead of taking the device TUN. Its own sockets
     * are protected via the JNI protector, so the WARP leg leaves over the carrier
     * link rather than looping back into our own TUN.
     *
     * The outer leg walks [CoreConfig.CHAIN_OUTER_LADDER] — MASQUE, then WireGuard,
     * then WoW — until one comes up, because which of them a carrier allows varies:
     * Hamrah-e-Aval has never carried WireGuard, while other SIMs connect on it
     * instantly. The winning rung is remembered per device, so the cost of finding
     * it is paid once rather than on every connect.
     */
    private fun startChainTunnel() {
        chainMode = true
        psiphonChained = true
        chainOuterCommitted = false
        chainOuterIsShard = false
        // FALSE in SOCKS mode, and this single line is the difference between the
        // two shapes of a chained run:
        //
        //  - VPN:   TUN + tun2socks, Psiphon on the fixed 1819, onConnected() bridges.
        //  - SOCKS: no TUN at all, Psiphon on the user's port, onConnected() stops at
        //           "the listener IS the deliverable".
        //
        // It was unconditionally true, which is what made the field report's chained
        // SOCKS session build a TUN, start tun2socks on the user's port and then be
        // judged dead by a health gate dialling 1819 — 373 KB had already crossed
        // the tunnel when "No reachability after 15 probes" tore it down.
        psiphonVpnMode = !proxyMode
        psiphonVpnActivated = false
        // chainMode is set first, so this reads the chained ladder and the chained
        // remembered rung. Reading the unchained key here is what started the very
        // first chained attempt on rung C — the one rung a SOCKS upstream cannot
        // carry — and burned its 75s budget before anything chainable was tried.
        ladderIndex = rememberedRungIndex()
        ladderAttempts = 0
        armRegionPhase()

        ConnectionStepsStore.reset()
        ConnectionStepsStore.update(ConnectionPhase.STARTING, progressPercent = 10, detail = "Starting Asha PoW…")

        try {
            worker.execute {
            try {
                NativeCore.attach(this)
                val outer = raiseOuterLeg()
                if (stopRequested.get()) {
                    stopOuterLeg()
                    return@execute
                }
                if (outer == null) {
                    if (CoreConfig.chainOuterIsAuto(this)) {
                        // Every outer leg (WARP MASQUE/WG/WOM/WoW + SHARD) was blocked on
                        // this carrier. Automatically fall back to Direct Psiphon (Domain-
                        // Fronted + Tactics + In-Proxy) so PoW still gets the user online!
                        ConnectionLog.record(
                            "Chain: all outer legs unavailable on this carrier — falling back to Direct Psiphon"
                        )
                        ConnectionStepsStore.note("Outer legs blocked — switching to Direct Psiphon")
                        sendStatus(STATUS_CONNECTING, "WARP blocked — connecting via Direct Psiphon…", 55)
                        stopOuterLeg()
                        chainMode = false
                        psiphonChained = false
                        chainOuterCommitted = false
                        chainOuterIsShard = false
                        ladderIndex = rememberedRungIndex()
                        ladderAttempts = 0
                        armRegionPhase()
                    } else {
                        val pinned = CoreConfig.chainOuterLabel(
                            CoreConfig.chainOuterCandidates(this).first()
                        )
                        error("$pinned could not carry Psiphon; try Auto in settings")
                    }
                } else {
                    ConnectionLog.record("Chain: outer leg ($outer) verified — starting Psiphon through it")
                    ConnectionStepsStore.update(ConnectionPhase.INNER, progressPercent = 65, detail = "Starting Psiphon through $outer…")
                    ConnectionStepsStore.note("Starting Psiphon through $outer")
                }

                // Create the TUN AFTER the outer WARP leg succeeds (so carrier DNS stays
                // live during WARP gateway scanning & key registration) and BEFORE Psiphon
                // starts (so Psiphon's Go NetworkMonitor never sees tun0 appear inside
                // onConnected() and never enters a 13-second restart loop).
                if (!proxyMode) {
                    val address = Tun2SocksManager.selectPrivateAddress()
                    val chainMtu = MtuAutoScan.tunMtu(
                        this,
                        MtuConfig.Method.PSIPHON,
                        MtuConfig.get(this, MtuConfig.Method.PSIPHON),
                    )
                    ConnectionLog.record("Chain: creating TUN before Psiphon starts (MTU $chainMtu)")
                    val chainBuilder = Builder()
                        .setSession("Asha Guard")
                        .setMtu(chainMtu)
                        .addAddress(address.ipAddress, address.prefixLength)
                        .addRoute("0.0.0.0", 0)
                        .addRoute(address.subnet, address.prefixLength)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        chainBuilder.setMetered(false)
                    }
                    if (TunEnginePref.isHev(this)) {
                        // Publish ONLY mapdns (198.18.0.2): adding 1.1.1.1/8.8.8.8 alongside
                        // mapdns lets Android netd fail over to raw UDP DNS which Psiphon's
                        // TCP-only SOCKS5 listener cannot carry.
                        chainBuilder.addDnsServer(HevEngine.MAP_DNS_ADDRESS)
                    } else {
                        chainBuilder
                            .addDnsServer(address.router)
                            .addDnsServer("1.1.1.1")
                            .addDnsServer("8.8.8.8")
                    }
                    tun = chainBuilder
                        .applyLanAccess(tun = address)
                        .applyIranBypass()
                        .applySplitTunneling()
                        .establish() ?: error("Android could not establish the VPN interface")
                    vpnModeActive.set(true)
                } else {
                    ConnectionLog.record(
                        "Chain in SOCKS mode — no VPN interface; WARP carries Psiphon and " +
                            "Psiphon publishes the listener"
                    )
                }

                // --- Inner leg: Psiphon, dialling out through the outer SOCKS ---
                //
                // The port must match what buildPsiphonConfig() puts in
                // LocalSocksProxyPort, because this is the number every consumer
                // reads: tun2socks in VPN mode, and the UI's health gate plus the
                // user's own apps in SOCKS mode. Hardcoding SOCKS_PORT here while
                // the config carried the user's port is precisely the mismatch that
                // produced "No reachability after 15 probes" over a live tunnel.
                activeSocksPort = plannedSocksPort()
                startPsiphonTunnel()
                sendStatus(
                    STATUS_CONNECTING,
                    if (outer != null) "Connecting Psiphon through $outer…" else "Connecting Direct Psiphon…",
                )
            } catch (e: Exception) {
                ConnectionLog.record("Chain start failed: ${e.message}")
                stopOuterLeg()
                chainMode = false
                psiphonChained = false
                ConnectionStepsStore.update(ConnectionPhase.FAILED, detail = e.message ?: "Chain start failed")
                failAndStop(e.message ?: "Chain start failed")
            }
        }
        } catch (e: Exception) {
            ConnectionLog.record("Chain worker dispatch failed: ${e.message}")
            chainMode = false
            psiphonChained = false
            failAndStop("Failed to start chain worker: ${e.message}")
        }
    }

    /**
     * Bring up a Tor session: TUN → tun2socks → TorSocksFront → Tor → circuit.
     *
     * Deliberately shaped like the plain Psiphon path rather than the Rust-core
     * one, because the sequencing constraint is the same: the TUN must exist
     * before the tunnel process starts, or Android's new-network callback makes
     * the tunnel treat tun0 as a network change and restart.
     *
     * Unlike Psiphon this path is **synchronous** — there is no connect callback
     * to wait on. [TorManager.start] blocks on its worker thread until bootstrap
     * reaches 100% or every mode has failed, so tun2socks is started right here
     * once it returns true.
     *
     * ## Tor over WARP
     *
     * When [TorManager.chainArmed] agrees, a WARP leg is raised first and Tor is
     * pointed at its SOCKS listener, exactly as Psiphon-over-WARP does — the same
     * [raiseOuterLeg] ladder (MASQUE → WireGuard → WoW) and the same per-device
     * memory of which rung worked, untouched. Only Tor's own ladder narrows:
     * Direct then Meek, because those are the two that were measured working
     * through a proxy (see [TorManager] `chainedLadder`).
     *
     * [chainMode] is set for a chained Tor run as well, and it is load-bearing for
     * three behaviours in [onEvent] that are about the outer leg rather than about
     * Psiphon: the premature CONNECTED is swallowed, the outer traffic counters are
     * dropped in favour of the inner leg's, and the outer exit IP is not published
     * as the session's exit. All three are exactly what a chained Tor run needs.
     * The Psiphon-specific reads of [chainMode] are unreachable here: no
     * `psiphonLadder`, no `armRegionPhase`, no Psiphon config is built on this path.
     *
     * Note what is still NOT done here: no ladder, no `armRegionPhase`, no
     * `recordWorkingPlainTransport`. Those all belong to the Psiphon/WARP
     * transports. Tor keeps its own mode memory inside [TorManager].
     */
    private fun startTorTunnel() {
        val chained = TorManager.chainArmed(this)
        chainMode = chained
        chainOuterCommitted = false

        try {
            worker.execute {
            try {
                // --- Outer leg, when armed: WARP first, then Tor inside it ---
                var outer: String? = null
                var activeChained = chained
                if (activeChained) {
                    NativeCore.attach(this)
                    outer = raiseOuterLeg(inner = "Tor")
                    if (outer != null) {
                        TorManager.useUpstreamProxy("127.0.0.1:${CoreConfig.CHAIN_SOCKS_PORT}")
                        ConnectionLog.record("Chain: outer leg ready — bootstrapping Tor through $outer")
                    } else if (!stopRequested.get()) {
                        // Smart auto-fallback: if WARP cannot connect on this carrier,
                        // fall back to unchained Tor (WebTunnel / Meek / obfs4 / Snowflake)
                        // instead of abandoning the Tor connect.
                        stopOuterLeg()
                        activeChained = false
                        chainMode = false
                        TorManager.useUpstreamProxy(null)
                        ConnectionLog.record(
                            "Tor: outer WARP leg unavailable — automatically falling back to direct/bridge Tor"
                        )
                    } else {
                        return@execute
                    }
                } else {
                    TorManager.useUpstreamProxy(null)
                }

                sendStatus(
                    STATUS_CONNECTING,
                    if (outer != null) "Starting Tor through $outer…" else "Starting Tor…",
                    5,
                )
                ConnectionLog.record("Tor: bootstrapping before TUN establish (keeps carrier DNS live for PT)")
                // Tor is the one transport that reports genuine progress, so the
                // percentage under "Connecting" is its own bootstrap figure.
                startTorProgressPolling()

                if (!TorManager.start(this)) {
                    error(
                        when {
                            // Named before the generic messages: this one is a
                            // settings problem, not a network one, and tor never
                            // even started — it would reject a torrc that says
                            // UseBridges with no bridge.
                            TorManager.selectedMode(this) == TorManager.TorMode.MANUAL &&
                                !TorManager.manualReady(this) ->
                                "No bridge saved — open Manual bridge in settings and paste one"
                            // Inside the chain only Direct and Meek are tried, so
                            // "any method" would overstate what was attempted and
                            // send the user looking for a network fault. Disarming
                            // the chain is the actionable next step, since obfs4
                            // and Snowflake are available unchained.
                            outer != null -> "Tor could not connect through $outer; " +
                                "turn Tor over WARP off to try obfs4 and Snowflake"
                            TorManager.selectedMode(this) == TorManager.TorMode.AUTO ->
                                "Tor could not connect with any method on this network"
                            // A manual bridge that fails is the user's own line, so
                            // the fix is that line — not our mode picker.
                            TorManager.selectedMode(this) == TorManager.TorMode.MANUAL ->
                                "Your bridge did not connect — check the line, or try Auto"
                            // Name the pinned mode: the fix is to change it or
                            // switch to Auto, not to retry the same thing.
                            else -> "Tor could not connect over " +
                                "${TorManager.selectedMode(this).label}; try Auto"
                        }
                    )
                }
                stopTorProgressPolling()
                if (stopRequested.get()) {
                    TorManager.stop()
                    if (activeChained) stopOuterLeg()
                    return@execute
                }

                // Establish TUN AFTER Tor + TorSocksFront are up: unlike Psiphon,
                // libtor.so and libobfs4proxy.so have no Android NetworkMonitor
                // restart loop, while creating a TUN with only `address.router`
                // BEFORE Tor bootstrapped blackholed Android netd DNS lookups for
                // Meek (www.phpmyadmin.net) and Snowflake (www.cdn77.com / STUN).
                val address = Tun2SocksManager.selectPrivateAddress()
                val torMtu = MtuAutoScan.tunMtu(this, MtuConfig.Method.TOR, MtuConfig.get(this, MtuConfig.Method.TOR))
                ConnectionLog.record("Tor: bootstrapped — creating TUN (MTU $torMtu)")
                val torBuilder = Builder()
                    .setSession("Asha Guard")
                    .setMtu(torMtu)
                    .addAddress(address.ipAddress, address.prefixLength)
                    .addRoute("0.0.0.0", 0)
                    .addRoute(address.subnet, address.prefixLength)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    torBuilder.setMetered(false)
                }
                val useHevForTor = TunEnginePref.isHev(this)
                if (useHevForTor) {
                    torBuilder.addDnsServer(HevEngine.MAP_DNS_ADDRESS)
                } else {
                    torBuilder.addDnsServer(address.router)
                }
                val establishedTun = torBuilder
                    .applyLanAccess(tun = address)
                    .applyIranBypass()
                    .applySplitTunneling()
                    .establish() ?: error("Android could not establish the VPN interface")
                tun = establishedTun
                vpnModeActive.set(true)

                val mode = TorManager.activeMode?.label ?: "Tor"
                activeSocksPort = TorManager.FRONT_SOCKS_PORT
                // Pass real kernel TUN fd directly to HevEngine / ZeptunEngine (matching
                // MSN-GUARD v3.5 & ZedSecure); only wrap LegacyEngine (BadVPN) with TunPacketFilter.
                val targetTun = if (useHevForTor) {
                    establishedTun
                } else {
                    applyGuardPacketFilterFlags()
                    TunPacketFilter.attach(establishedTun, torMtu)
                }
                val bridged = TunEngineManager.start(this, targetTun, TorManager.FRONT_SOCKS_PORT, mtu = torMtu, dnsOnly = true)
                if (targetTun !== establishedTun) runCatching { targetTun.close() }
                if (!bridged) {
                    error(Tun2SocksManager.lastError.ifBlank { "Could not start device routing" })
                }

                currentVpnIp = ""
                val via = if (outer != null) "$mode over $outer" else mode
                sendStatus(STATUS_CONNECTED, "Tor connected via $via")
                ConnectionLog.record("Tor: connected via $via")
                // The mode is only known now, and it is part of the notification's
                // subtitle ("Tor (Meek)").
                repostNotification()
                startTrafficPolling()
                startWatchdog()
            } catch (e: Exception) {
                stopTorProgressPolling()
                ConnectionLog.record("Tor start failed: ${e.message}")
                TorManager.stop()
                // The outer leg is the service's to stop; TorManager only owns tor
                // and its PT. Left running it would hold the core and make the next
                // connect fail with "already running".
                if (chained) stopOuterLeg()
                chainMode = false
                psiphonChained = false
                failAndStop(e.message ?: "Tor start failed")
            }
        }
        } catch (e: Exception) {
            ConnectionLog.record("Tor worker dispatch failed: ${e.message}")
            if (chained) stopOuterLeg()
            chainMode = false
            psiphonChained = false
            failAndStop("Failed to start Tor worker: ${e.message}")
        }
    }

    /**
     * Bring up a SHARD session: TUN → tun2socks → [ShardSocksFront] → xray → node.
     *
     * Shaped like [startTorTunnel] rather than the Psiphon path, and for the same
     * reason: [ShardManager.start] blocks until the node is chosen and its listener
     * accepts, so there is no callback to wait on and tun2socks is started right
     * here once it returns true.
     *
     * ## Order, and why it is this order
     *
     *  1. TUN first. Same constraint as every other transport here — a TUN that
     *     appears after the tunnel process starts looks like a network change to it.
     *  2. xray next ([ShardManager.start]), which races the pool and leaves one
     *     node's listener on [ShardManager.SOCKS_PORT].
     *  3. [ShardSocksFront] on 1825, pointed at that listener.
     *  4. tun2socks last, pointed at 1825 — never at xray directly, because
     *     tun2socks sends UDP to a udpgw server and xray does not speak udpgw.
     *
     * ## No dnsOnlyUdpgw
     *
     * The opposite of Tor. [ShardSocksFront] forwards every UDP flow through a real
     * SOCKS5 UDP ASSOCIATE — verified against the live pool, 19 of 28 nodes answered
     * DNS over it — so QUIC, Telegram calls and games work. Setting the flag would
     * throw away the one capability this transport has that Tor does not.
     *
     * ## No chain, no ladder, no region phase
     *
     * SHARD's own pool is its ladder: [ShardManager] races a slice of it on every
     * connect and the watchdog rotates within it. Wrapping it in WARP is not offered
     * — the nodes are reached over TLS on 443 through Cloudflare, which is what the
     * chain exists to achieve for Psiphon.
     */
    /**
     * Bring up an official Lantern Radiance session (ported from MSN-GUARD v3.5).
     *
     * Radiance runs as an isolated Android PIE executable (`liblantern.so`) and
     * requests the Android TUN fd over a local Unix socket (`tun-handoff.sock`),
     * using `RADIANCE_POOL=iran|global` and `--locale fa-IR` (AliDNS) so Iranian
     * DPI does not reset direct-path DNS lookups.
     */
    private fun startLanternTunnel() {
        val attempt = LanternEngine.armForStart()
        try {
            worker.execute {
                try {
                    if (!LanternEngine.isCurrent(attempt)) return@execute
                    if (proxyMode) error("Lantern requires VPN mode (switch Tunnel type to VPN)")
                    if (!LanternEngine.isAvailable(this@GuardVpnService)) {
                        error("Lantern engine requires a 64-bit ARM (arm64-v8a) device")
                    }
                    sendStatus(STATUS_CONNECTING, "Starting Lantern servers…", 15)
                    ConnectionStepsStore.update(
                        ConnectionPhase.OUTER,
                        progressPercent = 20,
                        detail = "Booting Lantern Radiance…",
                        outerLabel = "Lantern",
                    )
                    ConnectionLog.record("Lantern: step 1/4 — booting Radiance sidecar")
                    if (!LanternEngine.ensureSidecarForConnect(this@GuardVpnService, attempt)) {
                        if (!LanternEngine.isCurrent(attempt)) return@execute
                        error(LanternEngine.errorMessage().ifBlank { "Could not boot Lantern engine" })
                    }
                    if (!LanternEngine.isCurrent(attempt)) return@execute
                    ConnectionLog.record("Lantern: step 2/4 — arming TUN handoff service")
                    sendStatus(STATUS_CONNECTING, "Connecting to Lantern…", 45)
                    if (!LanternEngine.startTunHandoffService(this@GuardVpnService, ::establishLanternTun)) {
                        if (!LanternEngine.isCurrent(attempt)) return@execute
                        error(LanternEngine.errorMessage().ifBlank { "Could not arm Lantern TUN handoff" })
                    }
                    if (!LanternEngine.isCurrent(attempt)) return@execute
                    ConnectionLog.record("Lantern: step 3/4 — connecting to public servers")
                    if (!LanternEngine.connect(this@GuardVpnService, attempt)) {
                        if (!LanternEngine.isCurrent(attempt)) return@execute
                        error(LanternEngine.errorMessage().ifBlank { "Could not connect to Lantern servers" })
                    }
                    if (!LanternEngine.isCurrent(attempt)) return@execute
                    ConnectionLog.record("Lantern: step 4/4 — connected")
                    activeSocksPort = LanternEngine.SOCKS_PORT

                    synchronized(lanternLifecycleLock) {
                        if (!LanternEngine.isCurrent(attempt)) return@execute
                        currentVpnIp = ""
                        TunnelStatus.isProxyMode = false
                        TunnelStatus.isNativeTunMode = false
                        ConnectionStepsStore.update(ConnectionPhase.CONNECTED, 100, "Lantern ready")
                        sendStatus(STATUS_CONNECTED, "Lantern connected")
                        ConnectionLog.record("Lantern: connected (official Radiance TUN path)")
                        repostNotification()
                        startLanternTrafficPolling()
                        startWatchdog()
                    }
                } catch (error: Throwable) {
                    val detail = error.message ?: error::class.java.simpleName
                    if (!LanternEngine.cancelConnect(attempt)) return@execute
                    ConnectionLog.record("Lantern start failed: $detail")
                    synchronized(lanternLifecycleLock) {
                        if (!LanternEngine.isStoppingAttempt(attempt)) return@execute
                        runCatching { TunEngineManager.stopAll() }
                        LanternEngine.disconnectAsync(attempt)
                        stopTrafficPolling()
                        runCatching { tun?.close() }
                        tun = null
                        vpnModeActive.set(false)
                    }
                    if (!LanternEngine.isStoppingAttempt(attempt)) return@execute
                    if (stopRequested.get() || userInitiatedStop.get()) return@execute
                    failAndStop(detail)
                }
            }
        } catch (e: Exception) {
            ConnectionLog.record("Lantern worker dispatch failed: ${e.message}")
            failAndStop("Failed to start Lantern worker: ${e.message}")
        }
    }

    private fun establishLanternTun(request: LanternEngine.TunRequest): ParcelFileDescriptor =
        synchronized(lanternLifecycleLock) {
            val builder = Builder()
                .setSession("Asha Guard — Lantern")
                .setMtu(request.mtu)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                builder.setMetered(false)
            }
            for ((address, prefix) in request.inet4) builder.addAddress(address, prefix)
            for ((address, prefix) in request.inet6) builder.addAddress(address, prefix)
            if (request.autoRoute) {
                val dns = request.dnsServers.ifEmpty { listOf("172.19.0.2") }
                for (server in dns) {
                    runCatching { builder.addDnsServer(InetAddress.getByName(server)) }
                }
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    if (request.routes4.isNotEmpty()) {
                        for ((address, prefix) in request.routes4) builder.addRoute(address, prefix)
                    } else if (request.inet4.isNotEmpty()) {
                        builder.addRoute("0.0.0.0", 0)
                    }
                    if (request.routes6.isNotEmpty()) {
                        for ((address, prefix) in request.routes6) builder.addRoute(address, prefix)
                    } else if (request.inet6.isNotEmpty()) {
                        builder.addRoute("::", 0)
                    }
                    for ((address, prefix) in request.excludes4) {
                        runCatching { builder.excludeRoute(IpPrefix(InetAddress.getByName(address), prefix)) }
                    }
                    for ((address, prefix) in request.excludes6) {
                        runCatching { builder.excludeRoute(IpPrefix(InetAddress.getByName(address), prefix)) }
                    }
                } else {
                    if (request.routeRanges4.isNotEmpty()) {
                        for ((address, prefix) in request.routeRanges4) builder.addRoute(address, prefix)
                    } else if (request.inet4.isNotEmpty()) {
                        builder.addRoute("0.0.0.0", 0)
                    }
                    if (request.routeRanges6.isNotEmpty()) {
                        for ((address, prefix) in request.routeRanges6) builder.addRoute(address, prefix)
                    } else if (request.inet6.isNotEmpty()) {
                        builder.addRoute("::", 0)
                    }
                }
            }
            val v4 = request.inet4.firstOrNull()
                ?: error("Lantern requested no IPv4 TUN address")
            val plan = Tun2SocksManager.PrivateAddress(
                ipAddress = v4.first,
                subnet = prefixToSubnet(v4.first, v4.second),
                prefixLength = v4.second,
                router = prefixToGateway(v4.first, v4.second),
            )
            builder.applyLanAccess(tun = plan).applyIranBypass().applySplitTunneling()
            runCatching { tun?.close() }
            val pfd = builder.establish()
                ?: error("Android could not establish the VPN interface")
            tun = pfd
            vpnModeActive.set(true)
            ConnectionLog.record("Lantern: TUN established (fd=${pfd.fd}, mtu=${request.mtu})")
            pfd
        }

    private fun prefixToSubnet(address: String, prefix: Int): String {
        val octets = InetAddress.getByName(address).address
        var host = 0
        for (octet in octets) host = (host shl 8) or (octet.toInt() and 0xFF)
        val net = if (prefix == 0) 0 else host and (-1 shl (32 - prefix))
        return listOf(
            (net ushr 24) and 0xFF,
            (net ushr 16) and 0xFF,
            (net ushr 8) and 0xFF,
            net and 0xFF,
        ).joinToString(".")
    }

    private fun prefixToGateway(address: String, prefix: Int): String {
        val subnet = prefixToSubnet(address, prefix)
        val octets = InetAddress.getByName(subnet).address.map { it.toInt() and 0xFF }
        val last = if (prefix >= 31) octets[3] else (octets[3] + 1).coerceAtMost(254)
        return "${octets[0]}.${octets[1]}.${octets[2]}.$last"
    }

    private fun startLanternTrafficPolling() {
        torTrafficTask?.cancel(false)
        torTrafficTask = try {
            ladderScheduler.scheduleAtFixedRate({
                try {
                    if (!shouldSampleTraffic()) return@scheduleAtFixedRate
                    if (!LanternEngine.isSessionActive) return@scheduleAtFixedRate
                    val counters = LanternEngine.trafficCountersOrNull() ?: return@scheduleAtFixedRate
                    updateTrafficNotification(counters.first, counters.second)
                } catch (_: Exception) {
                }
            }, 1L, 3L, TimeUnit.SECONDS)
        } catch (e: Exception) {
            Log.w(LOG_TAG, "Failed to schedule Lantern traffic polling: ${e.message}")
            null
        }
    }

    private fun startShardTunnel() {
        try {
            worker.execute {
            try {
                ConnectionStepsStore.reset()
                ConnectionStepsStore.update(ConnectionPhase.STARTING, progressPercent = 15, detail = "Finding a fast SHARD node…")
                ConnectionStepsStore.note("Racing SHARD pool (CA=${AndroidCaCerts.resolveCertDir().ifBlank { "keystore" }})")
                sendStatus(STATUS_CONNECTING, "Finding a fast node…", 15)
                ConnectionLog.record("SHARD: racing the pool before TUN establish (keeps carrier DNS live)")

                if (!ShardManager.start(this, verboseShardLog())) {
                    val err = ShardManager.lastError.ifBlank { "No public node could be reached" }
                    ConnectionStepsStore.failLast(err)
                    error(err)
                }
                if (stopRequested.get()) {
                    ShardManager.stop()
                    return@execute
                }
                // The pool is about to be raced again on the next connect, and the
                // lists that decide it age faster than releases do. Asked for here
                // rather than only in the Activity, because the tile and Always-on
                // VPN both start a session without one ever being on screen — the
                // exact installs a dead edge would strand. Fire-and-forget: it costs
                // nothing when nothing changed and never blocks the connect.
                RemotePolicy.refreshIfDue(this)
                SmartSplitSub.refreshIfDue(this)

                sendStatus(STATUS_CONNECTING, "Starting device routing…", 70)
                if (!ShardSocksFront.start(ShardManager.SOCKS_PORT, DnsUpstreams.list(this))) {
                    error("Could not start the UDP front-end")
                }

                val address = Tun2SocksManager.selectPrivateAddress()
                val shardMtu = MtuAutoScan.tunMtu(this, MtuConfig.Method.SHARD, MtuConfig.get(this, MtuConfig.Method.SHARD))
                ConnectionLog.record("SHARD: node ready — creating TUN (MTU $shardMtu)")
                val shardBuilder = Builder()
                    .setSession("Asha Guard")
                    .setMtu(shardMtu)
                    .addAddress(address.ipAddress, address.prefixLength)
                    .addRoute("0.0.0.0", 0)
                    .addRoute(address.subnet, address.prefixLength)
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    shardBuilder.setMetered(false)
                }
                val useHevForShard = TunEnginePref.isHev(this)
                if (useHevForShard) {
                    shardBuilder.addDnsServer(HevEngine.MAP_DNS_ADDRESS)
                } else {
                    shardBuilder.addDnsServer(address.router)
                }
                val establishedShardTun = shardBuilder
                    .applyLanAccess(tun = address)
                    .applyIranBypass()
                    .applySplitTunneling()
                    .establish() ?: error("Android could not establish the VPN interface")
                tun = establishedShardTun
                vpnModeActive.set(true)

                activeSocksPort = ShardSocksFront.LISTEN_PORT
                val targetShardTun = if (useHevForShard) {
                    establishedShardTun
                } else {
                    applyGuardPacketFilterFlags()
                    TunPacketFilter.attach(establishedShardTun, shardMtu)
                }
                val bridged = TunEngineManager.start(this, targetShardTun, ShardSocksFront.LISTEN_PORT, mtu = shardMtu)
                if (targetShardTun !== establishedShardTun) runCatching { targetShardTun.close() }
                if (!bridged) {
                    error(Tun2SocksManager.lastError.ifBlank { "Could not start device routing" })
                }

                currentVpnIp = ""
                val node = ShardManager.activeNode?.displayName ?: "a public node"
                sendStatus(STATUS_CONNECTED, "SHARD connected via $node")
                ConnectionLog.record("SHARD: connected via $node")
                repostNotification()
                startShardTrafficPolling()
                startWatchdog()
            } catch (e: Exception) {
                ConnectionLog.record("SHARD start failed: ${e.message}")
                ShardSocksFront.stop()
                ShardManager.stop()
                failAndStop(e.message ?: "SHARD start failed")
            }
        }
        } catch (e: Exception) {
            ConnectionLog.record("SHARD worker dispatch failed: ${e.message}")
            ShardSocksFront.stop()
            ShardManager.stop()
            failAndStop("Failed to start SHARD worker: ${e.message}")
        }
    }

    /** Whether the user asked for a verbose log; xray's level follows it. */
    private fun verboseShardLog(): Boolean =
        getSharedPreferences("settings", MODE_PRIVATE)
            .getString("log_level", "info")
            .let { it == "debug" || it == "trace" }

    /**
     * Feeds [ShardSocksFront]'s counters into the traffic pipeline.
     *
     * Separate task from [startTrafficPolling] only because the source object
     * differs; everything downstream — speed deltas, monthly totals, the
     * notification throttle — is the same [updateTrafficNotification] the other
     * transports use. Shares [torTrafficTask] as its handle so [stopTrafficPolling]
     * cancels whichever one is armed and no session can leave two pollers running.
     */
    private fun startShardTrafficPolling() {
        torTrafficTask?.cancel(false)
        shardPeakKbps = 0
        shardSampleRx = 0L
        shardSampleAt = 0L
        shardThroughputWrittenAt = 0L
        torTrafficTask = try {
            ladderScheduler.scheduleAtFixedRate({
                try {
                    if (!ShardSocksFront.isRunning) return@scheduleAtFixedRate
                    if (!shouldSampleTraffic()) return@scheduleAtFixedRate
                    val rx = ShardSocksFront.sessionRx
                    observeShardThroughput(rx)
                    updateTrafficNotification(ShardSocksFront.sessionTx, rx)
                } catch (_: Exception) {
                }
            }, 1L, 1L, TimeUnit.SECONDS)
        } catch (e: Exception) {
            Log.w(LOG_TAG, "Failed to schedule shard traffic polling: ${e.message}")
            null
        }
    }

    /**
     * Learn the active node's real download rate from traffic that is happening
     * anyway, and hand it to [ShardHealth] so the next race can prefer fast nodes.
     *
     * ## Why passive rather than a speed test
     *
     * Probe latency turns out to say almost nothing about bandwidth. Measured
     * across the 23 reachable nodes of the live pool, probe time against a 4 MB
     * download through the same node in the same minute: 778 ms → 108 Mbps, but
     * 1488 ms → 5.1 Mbps and 1773 ms → 98.5 Mbps. Ranking on latency alone
     * therefore puts a 5 Mbps node ahead of a 98 Mbps one, which is exactly the
     * "why is it slow" complaint.
     *
     * The honest fix would be to measure bandwidth during the race, but that
     * means downloading megabytes through a dozen nodes on the user's mobile data
     * at every connect. Instead the peak rate of the user's own traffic is
     * observed: when they load something large, that sample is the node's
     * capability, and it costs nothing.
     *
     * ## Why the peak and not the average
     *
     * The average over a session mostly measures how idle the user was. The peak
     * over a one-second window is the closest thing to "how fast can this node
     * go" that free observation can produce. It is an underestimate whenever the
     * user never asked for much, which is the safe direction: a node is only
     * promoted on evidence, never demoted for lack of it.
     *
     * Samples below [SHARD_THROUGHPUT_FLOOR_KBPS] are ignored — a few kilobytes
     * of keepalive traffic in a second is not a measurement — and the result is
     * written at most once per [SHARD_THROUGHPUT_WRITE_INTERVAL_MS] to keep this
     * off the flash. [ShardHealth.recordThroughput] smooths it into the previous
     * value, so one sample taken during congestion cannot mislabel a good node.
     */
    private fun observeShardThroughput(rx: Long) {
        val now = SystemClock.elapsedRealtime()
        val previousRx = shardSampleRx
        val previousAt = shardSampleAt
        shardSampleRx = rx
        shardSampleAt = now
        if (previousAt == 0L) return

        val elapsedMs = now - previousAt
        // Screen-off sampling stretches the window; a gap that long averages away
        // any peak, so it is not a usable measurement.
        if (elapsedMs !in 500L..3_000L) return
        val delta = rx - previousRx
        if (delta <= 0) return

        val kbps = (delta * 8 / elapsedMs).toInt()
        if (kbps < SHARD_THROUGHPUT_FLOOR_KBPS) return
        if (kbps > shardPeakKbps) shardPeakKbps = kbps

        if (shardThroughputWrittenAt != 0L &&
            now - shardThroughputWrittenAt < SHARD_THROUGHPUT_WRITE_INTERVAL_MS
        ) {
            return
        }
        val node = ShardManager.activeNode ?: return
        shardThroughputWrittenAt = now
        ShardHealth.recordThroughput(this, node, shardPeakKbps)
    }

    /**
     * Should this tick actually sample and broadcast?
     *
     * Once a second is right while the user is watching the dial move, and pure
     * waste while the screen is off — every sample builds an Intent, crosses
     * Binder to a broadcast nobody is registered for, and touches the monthly
     * accounting. Over a night that is ~29,000 broadcasts for numbers no one reads.
     *
     * With the screen off it drops to one sample every [SLEEP_SAMPLE_TICKS]
     * seconds. Nothing is lost by doing so: the front-ends expose cumulative
     * counters, and the monthly total is computed as a difference against the last
     * accounted value, so a longer gap yields exactly the same total. Only the
     * displayed instantaneous speed is averaged over a longer window, and there is
     * nobody looking at it.
     */
    protected fun isScreenInteractive(): Boolean = try {
        getSystemService(PowerManager::class.java)?.isInteractive ?: true
    } catch (_: Exception) {
        // Unknown: assume awake, i.e. keep the more responsive behaviour.
        true
    }

    private fun shouldSampleTraffic(): Boolean {
        val interactive = isScreenInteractive()
        if (interactive) {
            sleepSampleTick = 0
            return true
        }
        sleepSampleTick++
        if (sleepSampleTick < SLEEP_SAMPLE_TICKS) return false
        sleepSampleTick = 0
        return true
    }

    /**
     * Feeds [TorSocksFront]'s counters into the same traffic pipeline the other
     * transports use.
     *
     * [updateTrafficNotification] already owns everything downstream — speed
     * deltas, monthly totals with the rebase guard, notification throttling — so
     * this poll only has to present the numbers once a second; nothing about the
     * accounting is duplicated here.
     *
     * Runs on [ladderScheduler], which is idle for the whole life of a connected
     * Tor session: its other job, the Psiphon escalation timer, is cancelled
     * before any of this starts.
     */
    private fun startHevTrafficPolling() {
        torTrafficTask?.cancel(false)
        torTrafficTask = try {
            ladderScheduler.scheduleAtFixedRate({
                try {
                    if (!TunEngineManager.isRunningAny) return@scheduleAtFixedRate
                    if (!shouldSampleTraffic()) return@scheduleAtFixedRate
                    val stats = TunEngineManager.activeEngineStats()
                    if (stats != null && stats.size >= 4) {
                        // TProxyGetStats returns [txPackets, txBytes, rxPackets, rxBytes]
                        updateTrafficNotification(stats[1], stats[3])
                    }
                } catch (_: Exception) {
                }
            }, 1L, 1L, TimeUnit.SECONDS)
        } catch (e: Exception) {
            Log.w(LOG_TAG, "Failed to schedule Hev traffic polling: ${e.message}")
            null
        }
    }

    private fun startTrafficPolling() {
        torTrafficTask?.cancel(false)
        torTrafficTask = try {
            ladderScheduler.scheduleAtFixedRate({
                try {
                    if (!TorSocksFront.isRunning) return@scheduleAtFixedRate
                    if (!shouldSampleTraffic()) return@scheduleAtFixedRate
                    updateTrafficNotification(TorSocksFront.sessionTx, TorSocksFront.sessionRx)
                } catch (_: Exception) {
                }
            }, 1L, 1L, TimeUnit.SECONDS)
        } catch (e: Exception) {
            Log.w(LOG_TAG, "Failed to schedule tor traffic polling: ${e.message}")
            null
        }
    }

    private fun stopTrafficPolling() {
        torTrafficTask?.cancel(false)
        torTrafficTask = null
    }

    // ------------------------------------------------------ auto-reconnect

    /**
     * Watch an established tunnel and bring it back when it dies on its own.
     *
     * ## The bug this fixes
     *
     * Reported from the field: after some hours the notification still said
     * connected, but nothing had internet. Opening the app showed the tunnel
     * already disconnected, and tapping connect fixed it. Two separate faults
     * produced that:
     *
     *  1. **Nothing noticed.** On the Psiphon and Tor paths the data plane is
     *     `tun2socks` + a tunnel process. If those die without the service being
     *     told — a Psiphon controller exit after a long doze, tun2socks unwinding
     *     on a network change, Tor's process being killed by the OEM's memory
     *     manager — no callback fires. `connected` stays true and the
     *     notification keeps its last text forever. (The Rust-core path is
     *     different: its `finally` block runs and reports FAILED.)
     *  2. **Nothing recovered.** Even where the failure *was* reported, the only
     *     response was to paint the UI red and wait for a human.
     *
     * ## Shape
     *
     * A 30-second poll — the cheapest thing that can detect case 1 at all, and
     * ~2,900 wakeups over 24 hours of connection, which is inside the budget for
     * a foreground VPN service that is already holding a TUN. It only asks
     * questions that are free (are these threads/processes alive) and never
     * touches the network, so a doze-suppressed tick costs nothing.
     *
     * Deliberately **not** an HTTP health check: our own package is off the TUN
     * (`addDisallowedApplication`), so a probe from here rides the carrier link
     * and proves nothing about the tunnel — the same trap documented in
     * `openTunnelConnection`. Process liveness is the honest signal available in
     * the service.
     */
    private fun startWatchdog() {
        watchdogTask?.cancel(false)
        reconnectAttempts = 0
        watchdogTask = try {
            ladderScheduler.scheduleWithFixedDelay({
                try {
                    if (stopRequested.get() || userInitiatedStop.get()) return@scheduleWithFixedDelay
                    if (!connected.get()) return@scheduleWithFixedDelay
                    val dead = tunnelIsDead() ?: return@scheduleWithFixedDelay
                    // SHARD can usually be repaired without a disconnect: the pool has
                    // other nodes and the TUN, tun2socks and the front-end are all still
                    // healthy, so only the process behind the port needs replacing. This
                    // is the "keep testing after connecting" behaviour — a race winner
                    // can die a minute later when its owner rotates the UUID, and that
                    // must not end the session.
                    if (currentProtocol.contains("SHARD") && rotateShardNode(dead)) {
                        return@scheduleWithFixedDelay
                    }
                    ConnectionLog.record("Watchdog: $dead — reconnecting")
                    onTunnelLost(dead)
                } catch (_: Exception) {
                }
            }, WATCHDOG_INTERVAL_S, WATCHDOG_INTERVAL_S, TimeUnit.SECONDS)
        } catch (e: Exception) {
            Log.w(LOG_TAG, "Failed to schedule watchdog task: ${e.message}")
            null
        }
    }

    /**
     * Replace the dead node under a live SHARD session.
     *
     * Only when the parts that would need a full reconnect are still up. tun2socks
     * holds the TUN fd and dials [ShardSocksFront] on a fixed port, and the front-end
     * dials xray on another fixed port, so swapping the xray process behind that port
     * is invisible to both — the user sees a stall of a second or two instead of a
     * disconnect.
     *
     * Returns false when the failure is not the node's (the front-end or routing
     * died), leaving the caller to take the ordinary reconnect path.
     */
    private fun rotateShardNode(reason: String): Boolean {
        if (!Tun2SocksManager.isRunning || !ShardSocksFront.isRunning) return false
        if (shardRotations >= MAX_SHARD_ROTATIONS) {
            ConnectionLog.record(
                "SHARD: $shardRotations rotations without a stable node — falling back to a full reconnect"
            )
            return false
        }
        shardRotations++
        ConnectionLog.record("SHARD: $reason — rotating node ($shardRotations)")
        sendStatus(STATUS_CONNECTING, "Switching to another node…", 60)
        val ok = try {
            ShardManager.rotate(this, verboseShardLog())
        } catch (e: Exception) {
            ConnectionLog.record("SHARD rotate failed: ${e.message}")
            false
        }
        if (!ok) return false
        // A fresh baseline: the next tick must compare against post-rotation
        // counters, not the ones that were current when the old node died.
        shardLastTx = ShardSocksFront.sessionTx
        shardLastRx = ShardSocksFront.sessionRx
        shardStrikes = 0
        val node = ShardManager.activeNode?.displayName ?: "a public node"
        // The exit changed, so the previous session's measurement is now wrong.
        currentVpnIp = ""
        lastExitIp = ""
        currentCountry = ""
        sendStatus(STATUS_CONNECTED, "SHARD connected via $node")
        ConnectionLog.record("SHARD: now on $node")
        repostNotification()
        return true
    }

    private fun stopWatchdog() {
        watchdogTask?.cancel(false)
        watchdogTask = null
    }

    /**
     * Reason the current data path is broken, or null when it looks healthy.
     *
     * Per-transport because each has a different thing that can die silently.
     * Everything checked here is a local liveness flag; nothing blocks.
     */
    private fun tunnelIsDead(): String? {
        // Whole-device routing is common to Psiphon, the chain and Tor. Without
        // it, packets from the TUN reach nothing regardless of tunnel state.
        //
        // Deliberately NOT required in proxy mode: there is no TUN and no
        // tun2socks, so demanding it would report a healthy proxy as dead on the
        // first watchdog tick and auto-reconnect would loop forever.
        val needsRouting = psiphonVpnMode || currentProtocol.contains("TOR") ||
            currentProtocol.contains("SHARD") || (!proxyMode && !TunnelStatus.isNativeTunMode && AetherCliProcessManager.isRunning)
        if (needsRouting && !TunEngineManager.isRunningAny) return "device routing stopped"

        if (currentProtocol.contains("LANTERN")) {
            return if (LanternEngine.isRunning) null else "the Lantern tunnel stopped"
        }

        // SHARD: three things can die independently, and they are reported in the
        // order that decides what the caller does about it — the two repairable ones
        // (xray, and the node behind it) before the front-end, which is not.
        if (currentProtocol.contains("SHARD")) {
            if (!ShardManager.isRunning) return "the node process exited"
            if (!ShardSocksFront.isRunning) return "the SHARD front-end stopped"

            // Traffic beats probes. If the session moved bytes since the last tick,
            // the node is carrying traffic by definition and no probe result can
            // outvote that.
            //
            // This is what made 1.7.2 feel unstable. In the field log every one of
            // the five rotations happened in the *same second* as real traffic
            // through the tunnel — the last access line before "stopped answering"
            // was at 17:55:02 for a 17:55:07 rotation, and at 21:40:29 for a
            // 21:40:29 one. A single probe timeout was replacing the whole xray
            // process, which kills every open TCP flow: that is precisely the
            // "speed jumps, then drops, then a cut in the middle" the user
            // reported, and the node was never the problem.
            //
            // But only DOWNSTREAM bytes prove the far end is alive. A 1.7.15 field
            // log showed the blind spot: the winner sat on an edge address the
            // publisher had declared dead, the connect probe passed, and then every
            // mux dial failed — `tls: handshake failure` and `500` — for the rest of
            // the log with no rotation. Apps kept retrying, so `tx` kept moving and
            // this branch kept voting "healthy" for a node that could not open a
            // single connection.
            //
            // So: rx moving is still an unconditional pass, while tx moving alone
            // only earns a probe. A real upload with a live node passes that probe;
            // a node that cannot dial fails it twice and rotates.
            val tx = ShardSocksFront.sessionTx
            val rx = ShardSocksFront.sessionRx
            val downstreamMoved = rx != shardLastRx
            val upstreamMoved = tx != shardLastTx
            shardLastTx = tx
            shardLastRx = rx
            if (downstreamMoved) {
                shardStrikes = 0
                return null
            }

            // Idle session with the screen off: do not probe at all on most ticks.
            //
            // The probe is a real HTTP request through the tunnel, so at the 30 s
            // watchdog interval it wakes the radio 120 times an hour to check a
            // tunnel that nothing is using. Nothing is lost by waiting: with no
            // traffic there is no user to inconvenience, and the moment an app does
            // send something the branch above sees the counters move. The liveness
            // flags checked above (process alive, front-end up, routing up) are
            // local and still evaluated every tick.
            //
            // Skipped when only upstream moved: that is an app actively retrying,
            // the case the rx/tx split above exists to catch, and deferring the
            // probe for four ticks is exactly how the dead-edge session stayed
            // unrotated. Battery cost is bounded — this needs traffic to trigger,
            // and traffic means the radio is already awake.
            if (!isScreenInteractive() && !upstreamMoved) {
                shardIdleProbeTick++
                if (shardIdleProbeTick < SHARD_SLEEP_PROBE_TICKS) return null
                shardIdleProbeTick = 0
            } else {
                shardIdleProbeTick = 0
            }

            // Idle session: now a probe is the only signal available. Two
            // consecutive failures required, because one 5 s timeout on a congested
            // carrier link is normal and is not worth dropping every open
            // connection for.
            if (ShardManager.isHealthy()) {
                shardStrikes = 0
                return null
            }
            shardStrikes++
            if (shardStrikes < SHARD_STRIKES_BEFORE_ROTATE) {
                ConnectionLog.record(
                    if (upstreamMoved) {
                        "SHARD: node not answering while apps retry ($shardStrikes/$SHARD_STRIKES_BEFORE_ROTATE)"
                    } else {
                        "SHARD: probe missed ($shardStrikes/$SHARD_STRIKES_BEFORE_ROTATE) — waiting, traffic is idle"
                    }
                )
                return null
            }
            shardStrikes = 0
            return if (upstreamMoved) {
                "the node accepted traffic but answered nothing"
            } else {
                "the node stopped answering"
            }
        }

        if (currentProtocol.contains("TOR")) {
            if (!TorManager.isRunning) return "the Tor process exited"
            if (!TorSocksFront.isRunning) return "the Tor front-end stopped"
            // Tor over WARP: tor stays alive when the outer leg dies, but every
            // circuit it holds is dead, so tor's own liveness is not enough here.
            // Checked last so a plainer cause is reported in preference to this.
            if (chainMode && !NativeCore.isRunning() && !AetherCliProcessManager.isRunning) return "the WARP leg carrying Tor stopped"
            return null
        }
        // A core-backed SOCKS session (MASQUE/WireGuard/WoW in proxy mode) has no Go
        // controller at all, so it is judged on the core's own liveness and must be
        // tested before the Psiphon checks below — otherwise `psiphonTunnel == null`
        // reports a perfectly healthy WARP listener as dead on the first tick and
        // auto-reconnect loops forever.
        if (proxyMode && !currentProtocol.contains("PSIPHON")) {
            return if (NativeCore.isRunning() || AetherCliProcessManager.isRunning) null else "the tunnel process stopped"
        }
        if (!proxyMode && !psiphonVpnMode && !currentProtocol.contains("PSIPHON") && AetherCliProcessManager.isRunning) {
            return if (TunEngineManager.isRunningAny) null else "device routing stopped"
        }
        // Proxy mode: the Go controller is the entire data path, so its absence is
        // the only thing that can break it. Same test as the VPN path, reached via
        // proxyMode because psiphonVpnMode is false here by construction.
        if ((psiphonVpnMode || proxyMode) && psiphonTunnel == null) return "the Psiphon tunnel is gone"
        // Chained SOCKS only: Psiphon dials every server through the core's listener
        // on CHAIN_SOCKS_PORT, so the outer leg dying leaves a Go controller that is
        // still "running" with no route out. In VPN mode this check is deliberately
        // NOT applied — that path is unchanged from the shipped build, and its
        // routing test above is what owns liveness there.
        if (chainMode && !NativeCore.isRunning() && !AetherCliProcessManager.isRunning && !(chainOuterIsShard && ShardManager.isRunning)) {
            return "the outer leg carrying Psiphon stopped"
        }
        return null
    }

    /**
     * Tear the dead session down and schedule its replacement.
     *
     * Runs on [ladderScheduler]; [stopTunnel] and [startTunnel] are both safe off
     * the main thread, and `teardownService = false` keeps the foreground service
     * (and therefore the notification and the VPN permission) alive across the
     * gap so the reconnect does not have to re-prompt the user.
     */
    private fun onTunnelLost(reason: String) {
        // A pause is not a drop: the tunnel came down because the user asked for it,
        // and a watchdog firing during the teardown is the expected consequence, not
        // a reason to reconnect. Every branch below either reconnects or seals the
        // device, both of which would fight the pause.
        if (paused.get()) {
            ConnectionLog.record("Tunnel ended for a pause; no reconnect, no kill switch")
            return
        }
        // A quick reconnect tears the old tunnel down on purpose, and on Psiphon the
        // controller's own `onExiting` arrives a moment later — after the restart has
        // cleared stopRequested, so the usual guard no longer covers it. Treating
        // that as a drop would schedule a second, competing reconnect.
        if (reconnectRequested.get()) {
            ConnectionLog.record("Tunnel ended during a quick reconnect; the restart owns it")
            return
        }
        // Read BEFORE any teardown: stopTunnel() clears proxyMode, and
        // killSwitchArmed() reads it. Asking afterwards would call a proxy-only
        // session "VPN mode" and seal a device that never had a TUN.
        val armed = killSwitchArmed()
        if (!autoReconnectEnabled()) {
            ConnectionLog.record("Auto reconnect is off — leaving the tunnel down")
            sendStatus(STATUS_FAILED, reason)
            connected.set(false)
            stopTunnel(notify = false)
            // Auto-reconnect being off must not seal the device when the user asked
            // for the tunnel to stay up. The kill switch is exactly that request, so
            // this path has to honour it the same way the native core's finally does
            // — before, a watchdog-detected drop on SHARD, Psiphon or Tor left
            // traffic on the carrier link with the switch on.
            if (sealWithKillSwitch(armed)) {
                sendStatus(STATUS_FAILED, "Kill switch active — tunnel dropped")
                return
            }
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
            return
        }
        stopWatchdog()
        connected.set(false)
        stopTunnel(notify = false, teardownService = false)
        // The backoff window is the leak the switch exists for: between the drop and
        // the next attempt there is no TUN at all, and on the 120s rung that is two
        // minutes of carrier-visible traffic. Sealing first means the retry replaces
        // a blocking TUN with a working one instead of opening a hole.
        sealWithKillSwitch(armed)
        scheduleAutoReconnect(reason)
        // Also register for connectivity changes so we can retry immediately
        // when the network comes back, instead of waiting for the backoff timer.
        registerConnectivityCallback()
    }

    /**
     * Whether a dropped tunnel should be replaced by a route-less TUN.
     *
     * Two conditions, and both are the user's own instruction: the switch is on,
     * and this is not proxy mode. Proxy mode is excluded for the reason stated at
     * the native core's teardown — no TUN was ever established there, nothing is
     * routed implicitly, so there is no leak to seal and building a TUN would put
     * up a VPN the user never consented to in this session.
     *
     * A user-initiated disconnect is NOT excluded here: the caller decides that.
     * [stopTunnel]'s own paths never consult this, so pressing disconnect still
     * ends the session cleanly.
     */
    private fun killSwitchArmed(): Boolean =
        !proxyMode &&
            getSharedPreferences("settings", MODE_PRIVATE).getBoolean("kill_switch", false)

    /**
     * Re-dial after a backoff, until it works or the user intervenes.
     *
     * Backoff is 5s, 15s, 30s, 60s, then 120s forever. Capped rather than
     * abandoned: the overnight case this exists for is a phone that lost its
     * data connection entirely, and the correct behaviour when service returns
     * three hours later is still to reconnect. A 2-minute ceiling costs one
     * wakeup per two minutes while offline, which is less than the OS already
     * spends retrying its own connectivity checks.
     */
    private fun scheduleAutoReconnect(reason: String) {
        if (userInitiatedStop.get()) return
        val config = storedConfig
        if (config == null) {
            ConnectionLog.record("Auto reconnect: no stored config; giving up")
            return
        }
        val delay = RECONNECT_BACKOFF_S[
            reconnectAttempts.coerceAtMost(RECONNECT_BACKOFF_S.size - 1)
        ]
        reconnectAttempts++
        // The UI is told CONNECTING, not FAILED: from the user's point of view the
        // app is working on it, and painting the dial red for a recovery that is
        // about to happen on its own is the wrong report.
        connectProgress = -1
        sendStatus(STATUS_CONNECTING, "Reconnecting after $reason…")
        ConnectionLog.record("Auto reconnect #$reconnectAttempts in ${delay}s")
        reconnectTask?.cancel(false)
        reconnectTask = try {
            ladderScheduler.schedule({
                try {
                    if (userInitiatedStop.get() || connected.get()) return@schedule
                    startTunnel(config)
                } catch (e: Exception) {
                    ConnectionLog.record("Auto reconnect failed to start: ${e.message}")
                    scheduleAutoReconnect("start failure")
                }
            }, delay, TimeUnit.SECONDS)
        } catch (e: java.util.concurrent.RejectedExecutionException) {
            ConnectionLog.record("Auto reconnect skipped: scheduler is terminated")
            reconnectTask = null
            return
        } catch (e: Exception) {
            Log.w(LOG_TAG, "Failed to schedule auto reconnect: ${e.message}")
            null
        }
    }

    private fun cancelAutoReconnect() {
        reconnectTask?.cancel(false)
        reconnectTask = null
        stopWatchdog()
        reconnectAttempts = 0
        unregisterConnectivityCallback()
    }

    /** Register a NetworkCallback to detect connectivity restoration and trigger immediate retry. */
    private fun registerConnectivityCallback() {
        if (connectivityCallback != null) return // Already registered
        connectivityManager = getSystemService(ConnectivityManager::class.java)
        connectivityCallback = object : ConnectivityManager.NetworkCallback() {
            override fun onAvailable(network: Network) {
                IdentityProvisioner.clearApiBlockedCache()
                val caps = connectivityManager?.getNetworkCapabilities(network)
                val isWifi = caps?.hasTransport(NetworkCapabilities.TRANSPORT_WIFI) == true
                if (isWifi) {
                    runCatching {
                        File(filesDir, "masque-gateway-cache.json").delete()
                        File(filesDir, "gool-lastconn").delete()
                        File(filesDir, "mim-lastconn").delete()
                        Unit
                    }
                }
                // Connectivity restored - reset backoff and try immediately if we're in auto-reconnect
                if (willAutoReconnect() && !userInitiatedStop.get()) {
                    if (connected.get()) {
                        ConnectionLog.record("Network interface changed while connected — restarting tunnel for new route")
                        reconnectRequested.set(true)
                        stopTunnel(teardownService = false)
                    }
                    ConnectionLog.record("NetworkCallback: connectivity restored, resetting backoff and retrying")
                    reconnectAttempts = 0
                    reconnectTask?.cancel(false)
                    reconnectTask = runCatching {
                        ladderScheduler.schedule({
                            try {
                                if (userInitiatedStop.get() || connected.get()) return@schedule
                                val config = storedConfig
                                if (config != null) startTunnel(config)
                            } catch (e: Exception) {
                                ConnectionLog.record("Auto reconnect after network restore failed: ${e.message}")
                                scheduleAutoReconnect("network restore failure")
                            }
                        }, 500, TimeUnit.MILLISECONDS)
                    }.onFailure {
                        ConnectionLog.record("Network restore retry skipped: scheduler is terminated")
                    }.getOrNull()
                }
            }

            override fun onLost(network: Network) {
                // Network lost - do nothing, watchdog will handle it
            }
        }
        val request = NetworkRequest.Builder()
            .addCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_RESTRICTED)
            .addCapability(NetworkCapabilities.NET_CAPABILITY_NOT_VPN)
            .addTransportType(NetworkCapabilities.TRANSPORT_CELLULAR)
            .addTransportType(NetworkCapabilities.TRANSPORT_WIFI)
            .addTransportType(NetworkCapabilities.TRANSPORT_ETHERNET)
            .build()
        try {
            connectivityManager?.registerNetworkCallback(request, connectivityCallback!!)
            ConnectionLog.record("NetworkCallback registered for auto-reconnect")
        } catch (e: Exception) {
            ConnectionLog.record("NetworkCallback registration failed: ${e.message}")
            connectivityCallback = null
            connectivityManager = null
        }
    }

    private fun unregisterConnectivityCallback() {
        val mgr = connectivityManager
        val cb = connectivityCallback
        if (mgr != null && cb != null) {
            try {
                mgr.unregisterNetworkCallback(cb)
                ConnectionLog.record("NetworkCallback unregistered")
            } catch (_: Exception) {}
        }
        connectivityCallback = null
        connectivityManager = null
    }

    private fun autoReconnectEnabled(): Boolean =
        getSharedPreferences("settings", MODE_PRIVATE)
            .getBoolean(AUTO_RECONNECT_PREF, AUTO_RECONNECT_DEFAULT)

    /**
     * Whether a dropped tunnel will be picked back up automatically.
     *
     * Both conditions matter: the feature must be on, and the user must not have
     * asked for the disconnect. Used to decide whether a drop is reported as a
     * failure (red dial, session over) or as a reconnect in progress.
     */
    private fun willAutoReconnect(): Boolean =
        autoReconnectEnabled() && !userInitiatedStop.get() && storedConfig != null && !paused.get()

    /**
     * Records that the current PLAIN transport reached the internet on this network.
     *
     * Only meaningful for the three transports the chain can use as its outer leg,
     * and only for an unchained run — inside the chain the byte counters belong to
     * Psiphon, and [raiseOuterLeg] already records that case directly and more
     * precisely.
     *
     * The threshold is deliberately the same 4 KiB the app's own verification gate
     * uses ([VERIFIED_RX_BYTES], mirroring MainActivity.VERIFY_MIN_RX_BYTES), and it
     * is on **RX only**:
     *
     *  - TX proves nothing. A dead or size-blind tunnel still sends: retransmits
     *    leave, the WireGuard health probe leaves, and none of it comes back. Every
     *    fake-connected bug in this project's history looked healthy on TX.
     *  - The floor must clear the core's own keepalive drip. The 3-second WireGuard
     *    data-plane probe pushes a few hundred bytes through a completely dead
     *    tunnel, so `rx > 0` would happily record a transport that carries nothing.
     *
     * Latches per session via [plainTransportRecorded] so this is one boolean test
     * per traffic sample once it has fired, not a SharedPreferences write per second.
     */
    private fun recordWorkingPlainTransport(rx: Long) {
        if (plainTransportRecorded) return
        if (chainMode || psiphonVpnMode) return
        if (rx < VERIFIED_RX_BYTES) return
        val transport = currentProtocol.lowercase()
        if (transport !in CoreConfig.CHAIN_OUTER_LADDER) return
        plainTransportRecorded = true
        getSharedPreferences("settings", MODE_PRIVATE).edit()
            .putString(CoreConfig.PLAIN_WORKING_TRANSPORT_PREF, transport)
            .apply()
        ConnectionLog.record(
            "$currentProtocol carried real traffic on this network — " +
                "Psiphon-over-WARP will try it first"
        )
    }

    /**
     * Try each WARP transport in turn until one is carrying traffic.
     *
     * Returns the label of the transport that came up, or null when none did.
     *
     * Starts from the rung with the best evidence for this network, then wraps, so
     * every rung still gets a turn but the likeliest one goes first. That matters
     * more here than in the Psiphon ladder: a rung the carrier blocks outright does
     * not fail fast — MASQUE keeps scanning gateways until its budget expires — so a
     * wrong starting rung costs the user most of a minute.
     *
     * Evidence is ranked, strongest first:
     *
     *  1. [CoreConfig.CHAIN_OUTER_PREF] — a transport that has carried Psiphon
     *     inside it before. Direct evidence about the exact job at hand.
     *  2. [CoreConfig.PLAIN_WORKING_TRANSPORT_PREF] — a transport that reached the
     *     internet unchained on this carrier. Weaker (carrying Psiphon is harder
     *     than carrying ordinary traffic, so this can still fail) but far better
     *     than a static order, and it is the common case for a user who used the
     *     app normally before arming the chain.
     *  3. Ladder order — a fresh install with no history at all starts at MASQUE and
     *     walks the usual sequence.
     *
     * Each rung gets its own budget (see [chainOuterBudgetMs]) and the core is fully
     * stopped between attempts: `aether_start_json` refuses to run twice
     * concurrently (its RUNNING compare_exchange returns "already running"), so the
     * next rung would fail instantly if the previous one were still unwinding.
     */
    private fun raiseOuterLeg(inner: String = "Psiphon"): String? {
        // Auto gives the whole ladder; a pinned transport gives just that one, with
        // no fallback — a pin exists to stop the app spending a minute on transports
        // the user already knows their carrier blocks.
        //
        // Tor and Psiphon read separate pins: the same outer leg suits them
        // differently, and the settings screen offers each its own row.
        val forTor = inner == "Tor"
        val ladder = CoreConfig.chainOuterCandidates(this, forTor)
        val auto = ladder.size > 1
        val prefs = getSharedPreferences("settings", MODE_PRIVATE)
        // -1, not 0: absent must be distinguishable from "rung 0 worked", or a fresh
        // install would look like it had already proven MASQUE and the plain-history
        // hint below would never be consulted.
        val chainMemory = prefs.getInt(CoreConfig.CHAIN_OUTER_PREF, -1)
        val plainHint = prefs.getString(CoreConfig.PLAIN_WORKING_TRANSPORT_PREF, null)
            ?.let { ladder.indexOf(it) }
            ?.takeIf { it >= 0 }
        val start = when {
            !auto -> 0
            chainMemory in ladder.indices -> chainMemory
            plainHint != null && plainHint in ladder.indices -> plainHint
            else -> 0
        }

        if (!auto) {
            ConnectionLog.record(
                "Chain: outer transport pinned to ${CoreConfig.chainOuterLabel(ladder[0])}"
            )
        } else if (chainMemory !in ladder.indices && plainHint != null) {
            // Say which evidence was used. Without this the reordering is invisible
            // and a support log cannot distinguish it from the static order.
            ConnectionLog.record(
                "Chain: no chained history yet — starting with " +
                    "${CoreConfig.chainOuterLabel(ladder[plainHint])}, which last carried " +
                    "real traffic on its own"
            )
        }

        for (offset in ladder.indices) {
            if (stopRequested.get()) return null
            val index = (start + offset) % ladder.size
            val protocol = ladder[index]
            val label = CoreConfig.chainOuterLabel(protocol)
            val budget = chainOuterBudgetMs(protocol)

            // The core must be fully idle before this rung starts. If a previous
            // rung is still unwinding, wait up to 5 seconds before giving up on it.
            // Never return null from the ladder; skipping to the next candidate
            // allows other outer transports (WireGuard, WoW, WOM) to be tried.
            if (NativeCore.isRunning()) {
                val waitDeadline = SystemClock.elapsedRealtime() + 5_000L
                while (NativeCore.isRunning() && SystemClock.elapsedRealtime() < waitDeadline) {
                    try { Thread.sleep(200) } catch (e: InterruptedException) { break }
                }
                if (NativeCore.isRunning()) {
                    ConnectionLog.record("Chain: core still busy after grace; skipping $label leg")
                    stopOuterLeg()
                    continue
                }
            }

            ConnectionLog.record(
                "Chain leg 1/2 attempt ${offset + 1}/${ladder.size}: " +
                    "$label → SOCKS ${CoreConfig.CHAIN_SOCKS_PORT} (${budget / 1000}s budget)"
            )
            sendStatus(STATUS_CONNECTING, "Raising the WARP leg of the chain: $label…")
            ConnectionStepsStore.update(
                ConnectionPhase.OUTER,
                progressPercent = 30,
                detail = "Connecting $label…",
                outerLabel = label,
            )
            ConnectionStepsStore.note("Connecting $label")

            val prefs = getSharedPreferences("settings", MODE_PRIVATE)
            val manualPref = prefs.getString("manual_endpoint", null)?.trim().orEmpty()
            val cleanPref = prefs.getString("clean_ip", null)?.trim().orEmpty()
            val cachedH2Pref = prefs.getString("clean_h2_peer", null)?.trim().orEmpty()

            val isManual = manualPref.isNotBlank() && CoreConfig.isWarpEndpoint(manualPref, protocol)
            val candidateClean = when {
                isManual -> manualPref
                cachedH2Pref.isNotBlank() && CoreConfig.isWarpEndpoint(cachedH2Pref, protocol) -> cachedH2Pref
                cleanPref.isNotBlank() && CoreConfig.isWarpEndpoint(cleanPref, protocol) -> cleanPref
                else -> null
            }
            val chosenEnroll = candidateClean?.let { CoreConfig.formatPeerForProtocol(it, protocol) }
            var outerConfig = CoreConfig.chainOuterJson(this, protocol, cleanIpOverride = chosenEnroll)
            var shardUpstreamInjected = false
            fun cleanupShardUpstream() {
                if (!shardUpstreamInjected) return
                shardUpstreamInjected = false
                val userUpstream = prefs.getString("upstream_proxy", null)?.trim().orEmpty()
                if (userUpstream.isNotBlank()) {
                    runCatching { android.system.Os.setenv("AETHER_UPSTREAM", userUpstream, true) }
                } else {
                    runCatching { android.system.Os.unsetenv("AETHER_UPSTREAM") }
                }
                stopProvisioningShard()
            }
            if (!AetherCliProcessManager.isBinaryAvailable(this) && !IdentityProvisioner.hasIdentity(this, protocol)) {
                ConnectionLog.record("Chain: outer leg ($protocol) needs identity provisioning")
                val shardProxy = provisionIdentityThroughShard(protocol)
                if (shardProxy != null) {
                    runCatching {
                        android.system.Os.setenv("AETHER_UPSTREAM", "socks5h://$shardProxy", true)
                        val json = JSONObject(outerConfig)
                        json.put("upstream_proxy", "socks5h://$shardProxy")
                        outerConfig = json.toString()
                        shardUpstreamInjected = true
                    }
                }
            }
            val h2Frag = CoreConfig.resolveH2Fragmentation(this)
            val isMasqueOuter = protocol.lowercase() in listOf("masque", "mim", "pow", "wom", "wg-over-masque")
            if (isMasqueOuter) {
                runCatching {
                    android.system.Os.setenv("AETHER_MASQUE_HTTP2", "1", true)
                    android.system.Os.setenv("AETHER_MASQUE_DATA_CHECK", "1", true)
                    android.system.Os.unsetenv("AETHER_MASQUE_NO_DATA_CHECK")
                    android.system.Os.setenv("AETHER_MASQUE_H2_FRAGMENT", if (h2Frag) "1" else "0", true)
                    android.system.Os.setenv("AETHER_API_FRAGMENT", if (h2Frag) "1" else "0", true)
                    android.system.Os.setenv("AETHER_API_CAMO", "1", true)
                    android.system.Os.setenv("AETHER_MASQUE_H2_LARGE_WINDOWS", "1", true)
                    android.system.Os.setenv("AETHER_MASQUE_H2_SOCKET_TUNING", "1", true)
                    android.system.Os.setenv("AETHER_MASQUE_H2_SPEED_PICK", "1", true)
                    android.system.Os.setenv("AETHER_QUIC_TUNED", "1", true)
                    android.system.Os.unsetenv("AETHER_WG_PEER")
                }
            } else if (protocol.lowercase() in listOf("wireguard", "wg", "gool", "wow", "warp-in-warp", "wiw")) {
                runCatching {
                    android.system.Os.unsetenv("AETHER_MASQUE_HTTP2")
                    android.system.Os.unsetenv("AETHER_MASQUE_H2_PEER")
                    android.system.Os.unsetenv("AETHER_MASQUE_DATA_CHECK")
                }
            }
            runCatching {
                if (isMasqueOuter) {
                    if (chosenEnroll != null) {
                        CoreConfig.ensureCleanH2Peers(this@GuardVpnService, listOf(chosenEnroll))
                    } else {
                        CoreConfig.ensureCleanH2Peers(this@GuardVpnService)
                    }
                    // Only pin AETHER_PEER/AETHER_MASQUE_H2_PEER when user explicitly configured
                    // a manual endpoint; otherwise allow libaether.so to rotate across all clean H2 peers.
                    if (isManual && chosenEnroll != null) {
                        android.system.Os.setenv("AETHER_PEER", chosenEnroll, true)
                        android.system.Os.setenv("AETHER_MASQUE_H2_PEER", chosenEnroll, true)
                    } else {
                        android.system.Os.unsetenv("AETHER_PEER")
                        android.system.Os.unsetenv("AETHER_MASQUE_H2_PEER")
                    }
                } else if (chosenEnroll != null && protocol.lowercase() in listOf("wireguard", "wg", "gool", "wow", "warp-in-warp", "wiw")) {
                    android.system.Os.setenv("AETHER_PEER", chosenEnroll, true)
                    android.system.Os.setenv("AETHER_WG_PEER", chosenEnroll, true)
                } else {
                    android.system.Os.unsetenv("AETHER_PEER")
                    android.system.Os.unsetenv("AETHER_MASQUE_H2_PEER")
                    android.system.Os.unsetenv("AETHER_WG_PEER")
                }
            }
            if (AetherCliProcessManager.isBinaryAvailable(this)) {
                val outerProto = if (protocol.lowercase() == "pow") "masque" else protocol.lowercase()
                val isMasqueOuter = AetherWarpArgsBuilder.isMasqueBased(outerProto)
                // Decouple identity provisioning from the live tunnel:
                // ensureKeysBlocking migrates legacy uac-pow*.toml files and uses
                // direct + SHARD `--upstream` ONLY for `--register`, tearing SHARD down
                // before the live outer leg dials directly (so stopping SHARD never kills
                // the live MASQUE/WG outer leg!).
                if (!com.ahoura.asha_scanner_ip.core.aether.AetherKeyManager.hasKeysFor(this, outerProto)) {
                    ConnectionLog.record("Chain: provisioning $outerProto identity before dialing outer leg")
                    com.ahoura.asha_scanner_ip.core.aether.AetherKeyManager.ensureKeysBlocking(this, outerProto) { msg ->
                        ConnectionStepsStore.note(msg)
                    }
                }
                cleanupShardUpstream()
                val outerMtu = MtuConfig.forWarpProtocol(this, outerProto.uppercase())
                var ready = false
                if (isMasqueOuter) {
                    val netKey = WarpTacticMemory.networkKey(this)
                    // Cap outer-leg MASQUE to 2 fast tactics (remembered/SNI + fast SNI-split)
                    // so a carrier that blocks MASQUE moves swiftly to WG/WOM/WoW/SHARD instead
                    // of stalling for 4 minutes!
                    val tactics = WarpTacticMemory.orderedTactics(
                        preferredTransport = "h2",
                        preferredH2Fragment = CoreConfig.resolveH2Fragmentation(this),
                        allowH3Fallback = false,
                        rememberedTactic = WarpTacticMemory.remembered(this, netKey),
                    ).take(2)
                    for ((tIdx, tactic) in tactics.withIndex()) {
                        if (stopRequested.get()) break
                        val outerSpec = AetherWarpArgsBuilder.fromContext(
                            context = this,
                            protocol = outerProto,
                            bindAddress = "127.0.0.1:${CoreConfig.CHAIN_SOCKS_PORT}",
                            transportOverride = tactic.transport,
                            upstreamProxy = "",
                            mtu = outerMtu,
                            allowManualPeer = isManual,
                            h2FragmentOverride = tactic.h2Fragment,
                            fragmentSizeOverride = tactic.fragmentSize.ifEmpty { null },
                            fragmentDelayOverride = tactic.fragmentDelay.ifEmpty { null },
                            scanModeOverride = tactic.scanMode,
                            quickReconnectOverride = if (tIdx == 0) null else false,
                            expandSniFallbacks = true,
                            startupSecsOverride = 22,
                        )
                        val built = AetherWarpArgsBuilder.build(outerSpec)
                        ConnectionLog.record(
                            "Chain: launching Aether v2.5 outer leg ($outerProto, tactic=${tactic.id}, sni=${outerSpec.masqueSni})"
                        )
                        if (tIdx > 0) {
                            sendStatus(STATUS_CONNECTING, "Trying ${tactic.label}…")
                            ConnectionStepsStore.note("Trying ${tactic.label}")
                        }
                        val startedPort = AetherCliProcessManager.start(
                            context = this,
                            args = built.args,
                            socksPort = CoreConfig.CHAIN_SOCKS_PORT,
                            extraEnv = built.env,
                            waitTimeoutMs = budget.coerceAtMost(28_000L),
                        )
                        if (startedPort) {
                            // Verify real internet traffic actually flows through 127.0.0.1:1820
                            // so we NEVER hand a blackholed/zombie gateway to Psiphon!
                            val passesTraffic = ShardProbe.check(CoreConfig.CHAIN_SOCKS_PORT, 5_000)
                            if (passesTraffic) {
                                WarpTacticMemory.recordSuccess(this, tactic, netKey)
                                ready = true
                                break
                            }
                            ConnectionLog.record(
                                "Chain: $outerProto tactic=${tactic.id} bound port ${CoreConfig.CHAIN_SOCKS_PORT} but dropped probe — rotating"
                            )
                            AetherCliProcessManager.stop()
                        } else {
                            ConnectionLog.record(
                                "Chain: $outerProto tactic=${tactic.id} failed (${AetherCliProcessManager.lastError.take(60)})"
                            )
                        }
                        if (stopRequested.get()) break
                    }
                } else {
                    val outerSpec = AetherWarpArgsBuilder.fromContext(
                        context = this,
                        protocol = outerProto,
                        bindAddress = "127.0.0.1:${CoreConfig.CHAIN_SOCKS_PORT}",
                        transportOverride = null,
                        upstreamProxy = "",
                        mtu = outerMtu,
                        allowManualPeer = isManual,
                        expandSniFallbacks = false,
                        startupSecsOverride = 20,
                    )
                    val built = AetherWarpArgsBuilder.build(outerSpec)
                    ConnectionLog.record("Chain: launching Aether v2.5 outer leg ($outerProto)")
                    val startedPort = AetherCliProcessManager.start(
                        context = this,
                        args = built.args,
                        socksPort = CoreConfig.CHAIN_SOCKS_PORT,
                        extraEnv = built.env,
                        waitTimeoutMs = budget,
                    )
                    if (startedPort) {
                        ready = ShardProbe.check(CoreConfig.CHAIN_SOCKS_PORT, 5_000)
                        if (!ready) {
                            ConnectionLog.record("Chain: $outerProto bound port ${CoreConfig.CHAIN_SOCKS_PORT} but failed live HTTP probe")
                            AetherCliProcessManager.stop()
                        }
                    }
                }
                if (ready) {
                    if (auto) {
                        getSharedPreferences("settings", MODE_PRIVATE).edit()
                            .putInt(CoreConfig.CHAIN_OUTER_PREF, index).apply()
                    }
                    chainOuterCommitted = true
                    ConnectionLog.record("Chain: $label is carrying the outer leg (Aether v2.5)")
                    ConnectionStepsStore.note("$label ready")
                    return label
                }
                if (stopRequested.get()) return null
                val err = AetherCliProcessManager.lastError.ifBlank { "did not connect" }
                ConnectionStepsStore.failLast("$label: ${err.take(60)}")
                ConnectionLog.record("Chain: $label outer leg failed ($err); moving on")
                stopOuterLeg()
                continue
            }

            val started = runCatching {
                if (protocol.lowercase() == "wom") {
                    val outerBridgeConfig = CoreConfig.toBridgeConfig(
                        this@GuardVpnService,
                        "wom",
                        mode = "proxy",
                        cleanIpOverride = chosenEnroll,
                        listenPort = CoreConfig.CHAIN_SOCKS_PORT,
                    )
                    val prep = NativeAetherBridge.prepare(outerBridgeConfig).getOrThrow()
                    Thread({
                        try {
                            isWomActive = true
                            val listener = NativeEngineListener {
                                ConnectionLog.record("Chain: WOM leg ready on port ${CoreConfig.CHAIN_SOCKS_PORT}")
                            }
                            val res = NativeAetherBridge.run(outerBridgeConfig, prep.peer, -1, listener)
                            if (!res.ok && !stopRequested.get()) {
                                val detail = res.error ?: "WOM leg exited"
                                ConnectionLog.record("Chain: $label leg ended: $detail")
                                if (chainOuterCommitted) {
                                    failAndStop(
                                        "The $label tunnel carrying $inner dropped",
                                        sealOnDrop = true,
                                    )
                                }
                            }
                        } catch (t: Throwable) {
                            ConnectionLog.record("Chain: $label leg threw: ${t.message}")
                            if (chainOuterCommitted && !stopRequested.get()) {
                                failAndStop(
                                    "The $label tunnel carrying $inner dropped",
                                    sealOnDrop = true,
                                )
                            }
                        } finally {
                            isWomActive = false
                        }
                    }, "chain-outer-$protocol").start()
                } else {
                    // Provisions or loads this protocol's identity. MASQUE and WireGuard
                    // keep separate ones, and a failure here (a refused registration, no
                    // network) is this rung's failure, not the chain's.
                    NativeCore.prepare(outerConfig)
                    Thread({
                        try {
                            val result = NativeCore.startProxy(outerConfig)
                            if (result != 0 && !stopRequested.get()) {
                                val detail = NativeCore.lastError()
                                    .ifBlank { "exited with code $result" }
                                ConnectionLog.record("Chain: $label leg ended: $detail")
                                if (chainOuterCommitted) {
                                    failAndStop(
                                        "The $label tunnel carrying $inner dropped",
                                        sealOnDrop = true,
                                    )
                                }
                            }
                        } catch (t: Throwable) {
                            ConnectionLog.record("Chain: $label leg threw: ${t.message}")
                            if (chainOuterCommitted && !stopRequested.get()) {
                                failAndStop(
                                    "The $label tunnel carrying $inner dropped",
                                    sealOnDrop = true,
                                )
                            }
                        }
                    }, "chain-outer-$protocol").start()
                }
            }.isSuccess

            if (!started) {
                cleanupShardUpstream()
                val err = NativeCore.lastError().ifBlank { "preparation failed" }
                ConnectionLog.record("Chain: $label could not be prepared: $err")
                ConnectionStepsStore.failLast("$label: $err")
                stopOuterLeg()
                continue
            }

            if (awaitOuterProxy(budget)) {
                cleanupShardUpstream()
                // Remember what worked, so the next automatic connect starts here.
                // Only meaningful for the full ladder: with a pin there is one entry
                // and the index would refer to the wrong transport later.
                if (auto) {
                    getSharedPreferences("settings", MODE_PRIVATE).edit()
                        .putInt(CoreConfig.CHAIN_OUTER_PREF, index).apply()
                }
                chainOuterCommitted = true
                ConnectionLog.record("Chain: $label is carrying the outer leg")
                ConnectionStepsStore.note("$label ready")
                return label
            }

            cleanupShardUpstream()

            if (stopRequested.get()) return null
            ConnectionStepsStore.failLast("$label did not connect")
            if (auto) {
                ConnectionLog.record(
                    "Chain: $label did not come up in ${budget / 1000}s; trying the next transport"
                )
            } else {
                // A pin has nothing to fall back to, by design.
                ConnectionLog.record(
                    "Chain: $label did not come up in ${budget / 1000}s and it is pinned; " +
                        "switch the outer transport to Auto in settings to try the others"
                )
            }
            stopOuterLeg()
        }
        // Smart 2-hop outer fallback: if every WARP outer leg failed in Auto mode,
        // try SHARD on CHAIN_SOCKS_PORT (Psiphon-over-SHARD) so the 2-hop chain
        // still succeeds even on carriers that completely block WARP endpoints.
        if (auto && !forTor && !stopRequested.get()) {
            ConnectionLog.record("Chain: WARP outer legs blocked — trying SHARD as outer leg on port ${CoreConfig.CHAIN_SOCKS_PORT}")
            sendStatus(STATUS_CONNECTING, "Trying SHARD outer leg…", 48)
            ConnectionStepsStore.note("Trying SHARD outer leg")
            if (ShardManager.start(this, verboseShardLog(), port = CoreConfig.CHAIN_SOCKS_PORT)) {
                chainOuterIsShard = true
                chainOuterCommitted = true
                ConnectionLog.record("Chain: SHARD is carrying the outer leg on port ${CoreConfig.CHAIN_SOCKS_PORT}")
                ConnectionStepsStore.note("SHARD outer leg ready")
                return "SHARD"
            }
            ShardManager.stop()
        }
        return null
    }

    private fun chainOuterBudgetMs(protocol: String): Long = when (protocol.lowercase()) {
        "masque", "pow" -> 28_000L
        "wireguard" -> 22_000L
        "gool" -> 30_000L
        "wom" -> 32_000L
        else -> 25_000L
    }

    /**
     * Stop the outer leg and wait for the core to actually let go.
     *
     * `aether_stop` only sets a flag; RUNNING stays true until the tunnel task
     * unwinds and drops its guard. Starting the next rung before that returns
     * "Aether tunnel already running" and the rung fails for the wrong reason.
     */
    private fun stopOuterLeg() {
        if (chainOuterIsShard) {
            chainOuterIsShard = false
            ShardManager.stop()
        }
        AetherCliProcessManager.stop()
        NativeCore.stop()
        val deadline = SystemClock.elapsedRealtime() + OUTER_STOP_GRACE_MS
        while (NativeCore.isRunning() && SystemClock.elapsedRealtime() < deadline) {
            try {
                Thread.sleep(200)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                return
            }
        }
        if (NativeCore.isRunning()) {
            ConnectionLog.record("Chain: previous outer leg is still shutting down")
        }
    }

    /**
     * Wait until the outer leg is genuinely ready to carry Psiphon.
     *
     * Gated on `aether_is_ready()`, NOT on the SOCKS port accepting a connection.
     * That distinction is the whole point: `socks::serve` binds its listener as soon
     * as the userspace netstack exists, before the tunnel behind it is validated, so
     * a port probe returns true almost immediately and would hand Psiphon a proxy
     * with nothing behind it. READY is set by `mark_ready()`, which the core only
     * calls once its data path is up — for MASQUE after data-plane validation, for
     * WoW after both legs are established.
     *
     * The port is then checked as well, since a ready tunnel with an unbound
     * listener would still fail Psiphon's UpstreamProxyURL validation.
     */
    private fun awaitOuterProxy(budgetMs: Long): Boolean {
        val startedAt = SystemClock.elapsedRealtime()
        val deadline = startedAt + budgetMs
        while (SystemClock.elapsedRealtime() < deadline) {
            if (stopRequested.get()) return false
            // A dead rung stops the core outright, so there is nothing left to wait
            // for — but only after it has had time to set RUNNING at all. The caller
            // has just spawned startProxy on another thread, and treating that gap as
            // "the rung died" would reject every rung the instant it was started.
            val elapsed = SystemClock.elapsedRealtime() - startedAt
            if (elapsed > OUTER_START_GRACE_MS && (!NativeCore.isRunning() && !isWomActive)) return false
            if ((NativeCore.isReady() || isWomActive) && outerProxyAccepts()) return true
            try {
                Thread.sleep(250)
            } catch (e: InterruptedException) {
                Thread.currentThread().interrupt()
                return false
            }
        }
        return false
    }

    /** Whether the core's chained SOCKS listener is accepting connections. */
    private fun outerProxyAccepts(): Boolean = runCatching {
        java.net.Socket().use { probe ->
            probe.connect(
                java.net.InetSocketAddress("127.0.0.1", CoreConfig.CHAIN_SOCKS_PORT),
                1_000,
            )
        }
    }.isSuccess

    private fun startTunnel(config: String) {
        if (!connected.compareAndSet(false, true)) return
        // Claims the service for this session. Every worker below captures the value
        // it saw here, so a teardown block that runs late can recognise that a newer
        // session has taken over and keep its hands off the lifecycle.
        val generation = ++sessionGeneration
        // A start supersedes any pending retry, whoever asked for it.
        reconnectTask?.cancel(false)
        reconnectTask = null
        nativeExitWasUnexpected = false
        paused.set(false)
        storedConfig = config
        currentProtocol = config.substringAfter("\"protocol\":\"").substringBefore('"').uppercase()
        // Fresh steps for every connect: reset() used to live only in the
        // chain path, so a manual WireGuard connect displayed the previous
        // PoW session's steps under the wrong protocol badge.
        MtuAutoScan.markSessionStart()
        ConnectionStepsStore.reset()
        ConnectionStepsStore.update(
            ConnectionPhase.STARTING,
            progressPercent = 10,
            detail = "Starting ${prettyProtocol()}…",
            outerLabel = prettyProtocol(),
        )
        currentVpnIp = ""
        // The country belongs to the session that just ended. Left set, the
        // notification would label a fresh tunnel with the previous exit's
        // country until something overwrote it.
        currentCountry = ""
        // The previous tunnel's exit belongs to the previous tunnel. Cleared here
        // as well as in stopTunnel because a reconnect goes straight from one
        // startTunnel to the next, and a stale address would otherwise be handed
        // to the UI as this session's measurement.
        lastExitIp = ""
        currentPing = ""
        // Every new tunnel makes the core start counting bytes from zero again
        // (rx_total/tx_total are locals inside tun::bridge). Anything here that
        // still holds the previous session's totals would then be compared
        // against a counter that just went backwards, so it all has to be reset
        // together, before the first sample of the new session arrives.
        resetSessionTraffic()
        // Per-session, like the traffic counters: a reconnect goes straight from one
        // startTunnel to the next, and carrying the previous session's count over
        // would spend the rotation budget before the new session had used any of it.
        shardRotations = 0
        shardStrikes = 0
        shardLastTx = -1L
        shardLastRx = -1L
        stopRequested.set(false)
        sessionEstablished.set(false)
        connectProgress = -1
        // Latched for the whole session — see [proxyMode]. Read once, here, so a
        // mid-session change of the setting cannot make teardown take the wrong
        // path.
        proxyMode = CoreConfig.proxyOnly(this)
        // FALSE in proxy mode, and that is what makes protectSocket() a no-op there:
        // protect() only means anything against a TUN this service established, and
        // in proxy mode no TUN exists, so calling it would be asking the framework to
        // exempt sockets from an interface that was never built.
        vpnModeActive.set(!proxyMode)
        // Belt and braces with the clear in stopTunnel(): a reconnect goes straight
        // from one startTunnel to the next without necessarily passing through the
        // teardown path, and these two flags decide whether this session counts as
        // "plain" for recordWorkingPlainTransport(). The branches below set them
        // again for the Psiphon and chained paths.
        chainMode = false
        psiphonChained = false
        psiphonVpnMode = false
        startAsForeground()

        // PROXY MODE: every transport except Tor can do it.
        //
        // Psiphon produces a listener natively (LocalSocksProxyPort on its Go
        // controller). MASQUE/WireGuard/WoW produce one through the core's
        // no-`tun_fd` branch in main.rs: it builds the userspace netstack and runs
        // `socks::serve` instead of `tun::bridge`. That is not a new code path —
        // it is exactly what the chain's outer leg has been doing in the field, so
        // the only thing that ever blocked these transports here was this check.
        //
        // Both CONNECT and UDP ASSOCIATE are implemented there (socks.rs), so
        // Telegram's voice calls and any UDP flow work, which is the one thing a
        // general-purpose SOCKS listener has to get right.
        //
        // TOR IS STILL REFUSED, and for an unchanged reason: what tun2socks talks
        // to is TorSocksFront, a udpgw-speaking bridge rather than a general SOCKS
        // server. Its `CMD_UDP_ASSOCIATE` path does not exist — it answers
        // REP_CMD_NOT_SUPPORTED — so an app pointed at it would fail on its first
        // UDP flow with no useful error. Tor's own SocksPort is the general server,
        // and LAN sharing publishes that instead; see writeTorrc.
        //
        // PSIPHON-OVER-WARP passes on purpose: its marker contains "PSIPHON", and
        // what it produces is still a Psiphon listener with the WARP leg underneath.
        if (proxyMode && currentProtocol.contains("TOR")) {
            connected.set(false)
            failAndStop(
                "SOCKS proxy mode cannot use Tor — switch to another transport, " +
                    "or set Tunnel type back to VPN"
            )
            return
        }

        // SHARD IS REFUSED IN PROXY MODE TOO, for a different reason than Tor.
        //
        // xray could serve a proxy perfectly well — it speaks general SOCKS5 with
        // UDP ASSOCIATE, which is precisely what Tor's front-end cannot. What is
        // missing is a byte counter: nothing in this app would be in that data
        // path, so the session would report 0 B forever and MainActivity's own
        // byte watch would paint a working proxy as "no traffic is passing". In VPN
        // mode ShardSocksFront sits in the path and counts.
        //
        // Nothing is lost by refusing: Share over LAN is what proxy mode is really
        // wanted for, and SHARD publishes its listener on the LAN from VPN mode —
        // xray binds 0.0.0.0 while tun2socks keeps using loopback — so a Windows
        // machine can use the tunnel with the whole phone still routed.
        if (proxyMode && currentProtocol.contains("SHARD")) {
            connected.set(false)
            failAndStop(
                "SHARD runs as a VPN, not a SOCKS proxy — set Tunnel type back to " +
                    "VPN; Share over LAN works there"
            )
            return
        }

        // PSIPHON-OVER-WARP must be tested before the plain PSIPHON branch: its
        // protocol name contains "PSIPHON" too, so the order of these checks is
        // what keeps the chain from being started as an ordinary Psiphon tunnel.
        if (currentProtocol.contains(CHAIN_PROTOCOL_MARKER)) {
            startChainTunnel()
            return
        }

        if (currentProtocol.contains("LANTERN")) {
            startLanternTunnel()
            return
        }

        // SHARD before TOR and PSIPHON for the same reason those two come before
        // the core: the Rust core is never started on this path, so it must not
        // fall through to NativeCore.attach().
        if (currentProtocol.contains("SHARD")) {
            startShardTunnel()
            return
        }

        // TOR is checked before PSIPHON only for symmetry with the chain marker
        // above; "TOR" and "PSIPHON" do not overlap as substrings, so the order
        // between these two is not load-bearing.
        if (currentProtocol.contains("TOR")) {
            startTorTunnel()
            return
        }

        // PSIPHON: callback-driven lifecycle — MUST NOT enter try/finally.
        // The finally block calls stopSelf() which destroys the service and kills Psiphon.
        if (currentProtocol.contains("PSIPHON")) {
            // In proxy mode this must stay FALSE: it is what onConnected() reads to
            // decide whether to start tun2socks, and the whole point of proxy mode
            // is that nothing is routed device-wide. The dead `if (!psiphonVpnMode)`
            // arm in onConnected() is the proxy path — this is what reaches it.
            psiphonVpnMode = !proxyMode
            psiphonVpnActivated = false
            // Start from the rung that last worked on this device. On the first
            // ever connect, or after a full ladder failure, this is rung 0.
            // chainMode is false on this path, so both the ladder and the key are
            // the unchained ones.
            ladderIndex = rememberedRungIndex()
            ladderAttempts = 0
            armRegionPhase()
            try {
                worker.execute {
                try {
                    ConnectionLog.record("Preparing PSIPHON identity")
                    // PROXY MODE: no TUN, no consent, no tun2socks. Psiphon binds the
                    // user's port itself and onConnected() stops at "ready".
                    if (proxyMode) {
                        val proxyPort = CoreConfig.proxyListenPort(this@GuardVpnService)
                        activeSocksPort = proxyPort
                        ConnectionLog.record(
                            "SOCKS proxy mode — no VPN interface; Psiphon will listen on 127.0.0.1:$proxyPort"
                        )
                        startPsiphonTunnel()
                        sendStatus(STATUS_CONNECTING, "Psiphon starting...")
                        return@execute
                    }
                    // Create the TUN first, then start Psiphon: this stops Psiphon's
                    // NetworkMonitor seeing tun0 appear as a network change, which
                    // used to cause a 13-second restart loop.
                    val socksPort = CoreConfig.SOCKS_PORT

                    // Address plan comes from tun2socks: the interface gets
                    // .ipAddress while lwIP answers on .router, which is also
                    // the DNS resolver the system will use. These must not be
                    // swapped or lwIP drops every packet.
                    val address = Tun2SocksManager.selectPrivateAddress()
                    val psiphonMtu = MtuAutoScan.tunMtu(
                        this@GuardVpnService,
                        MtuConfig.Method.PSIPHON,
                        MtuConfig.get(this@GuardVpnService, MtuConfig.Method.PSIPHON),
                    )

                    ConnectionLog.record("Creating TUN interface BEFORE Psiphon starts (MTU $psiphonMtu)")
                    val psiphonBuilder = Builder()
                        .setSession("Asha Guard")
                        .setMtu(psiphonMtu)
                        .addAddress(address.ipAddress, address.prefixLength)
                        .addRoute("0.0.0.0", 0)
                        .addRoute(address.subnet, address.prefixLength)
                    if (TunEnginePref.isHev(this@GuardVpnService)) {
                        // Publish ONLY mapdns (198.18.0.2): our app UID is excluded from TUN
                        // so Psiphon uses carrier/alternate DNS natively during bootstrap, and
                        // once HevEngine starts all device DNS goes cleanly through mapdns.
                        psiphonBuilder.addDnsServer(HevEngine.MAP_DNS_ADDRESS)
                    } else {
                        psiphonBuilder
                            .addDnsServer(address.router)
                            .addDnsServer("1.1.1.1")
                            .addDnsServer("8.8.8.8")
                    }
                    tun = psiphonBuilder
                        .applyLanAccess(tun = address)
                        .applyIranBypass()
                        .applySplitTunneling()
                        .establish() ?: error("Android could not establish the VPN interface")
                    vpnModeActive.set(true)
                    ConnectionLog.record("TUN ready — now starting Psiphon on port $socksPort")
                    // Pre-save the SOCKS port so onConnected() can start tun2socks immediately.
                    activeSocksPort = socksPort
                    startPsiphonTunnel()
                    sendStatus(STATUS_CONNECTING, "Psiphon starting...")
                } catch (e: Exception) {
                    ConnectionLog.record("Psiphon start failed: ${e.message}")
                    sendStatus(STATUS_FAILED, e.message)
                    connected.set(false)
                    // Same reason as failAndStop's guard, and the latch is consumed
                    // the same way: a quick reconnect has a restart queued and owns
                    // the lifecycle, so a failure here must not take the service (and
                    // the VPN consent) down with it.
                    if (reconnectRequested.compareAndSet(true, false)) {
                        ConnectionLog.record("Psiphon failure during a quick reconnect; service kept alive")
                        return@execute
                    }
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
            } catch (e: Exception) {
                ConnectionLog.record("Failed to dispatch Psiphon on worker: ${e.message}")
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            return
        }

        var needsIdentityProxy: String? = null
        val protocolLower = currentProtocol.lowercase()
        val usingAetherCli = AetherCliProcessManager.isBinaryAvailable(this)
        if (!usingAetherCli && (
            protocolLower.contains("wireguard") ||
            protocolLower.contains("masque") ||
            protocolLower.contains("gool") ||
            protocolLower.contains("warp") ||
            protocolLower.contains("mim")
            )
        ) {
            needsIdentityProxy = DEFERRED_IDENTITY_PROXY
        }

        try {
            worker.execute {
            try {

                // Remove a PLACEHOLDER masque identity, if one is on disk: a
                // masque identity is cert-bearing by definition, so a file
                // whose certificate is empty can only be a leftover from the
                // abandoned in-app provisioner. The core loads it, gets it
                // rejected, and dies — the "Reconnecting after the tunnel
                // dropped" loop. A real core-enrolled file always carries an
                // actual certificate and is never touched here. aether.toml
                // (wireguard) is deliberately left alone: the core legitimately
                // writes empty cert fields for wireguard identities.
                runCatching {
                    val masqueFile = java.io.File(filesDir, "aether-masque.toml")
                    if (masqueFile.exists() &&
                        masqueFile.readText().contains("cert_pem = \"\"")
                    ) {
                        masqueFile.delete()
                        ConnectionLog.record("Identity: removed placeholder aether-masque.toml (empty certificate)")
                    }
                }

                // Resolve the deferred identity decision on this thread: the
                // probe (and possibly raising xray) blocks, and ACTION_CONNECT
                // calls startTunnel on the main thread.
                var effectiveConfig = config
                if (needsIdentityProxy == DEFERRED_IDENTITY_PROXY) {
                    sendStatus(STATUS_CONNECTING, "Retrieving identity…", 10)
                    needsIdentityProxy = provisionIdentityThroughShard(currentProtocol)
                    effectiveConfig = if (needsIdentityProxy != null) {
                        runCatching {
                            // AETHER_UPSTREAM is the env the whiteaesther core
                            // reads; upstream_proxy in the JSON is what the
                            // libaether core reads. AETHER_SOCKS_PROXY is read
                            // by NEITHER binary and was removed.
                            android.system.Os.setenv("AETHER_UPSTREAM", "socks5h://$needsIdentityProxy", true)
                            val json = JSONObject(config)
                            json.put("upstream_proxy", "socks5h://$needsIdentityProxy")
                            json.toString()
                        }.getOrElse { config }
                    } else {
                        config
                    }
                    storedConfig = effectiveConfig
                }

                if (stopRequested.get()) {
                    connected.set(false)
                    sendStatus(STATUS_DISCONNECTED)
                    return@execute
                }

                // Aether v2.3.0: Ensure AETHER_ENROLL_ADDRESS is configured for WARP API registration & enrollment
                val prefs = getSharedPreferences("settings", MODE_PRIVATE)
                val manualEndpoint = prefs.getString("manual_endpoint", null)?.trim().orEmpty()
                val storedCleanIp = prefs.getString("clean_ip", null)?.trim().orEmpty()
                val isManual = manualEndpoint.isNotBlank() && CoreConfig.isWarpEndpoint(manualEndpoint, currentProtocol)
                val rawCleanIp = if (isManual) manualEndpoint else storedCleanIp.takeIf { CoreConfig.isWarpEndpoint(it, currentProtocol) }
                val chosenEnrollIp = if (rawCleanIp != null) CoreConfig.formatPeerForProtocol(rawCleanIp, currentProtocol) else null
                if (currentProtocol.lowercase() in listOf("masque", "mim", "wom", "wg-over-masque")) {
                    CoreConfig.ensureCleanH2Peers(this@GuardVpnService, listOfNotNull(chosenEnrollIp))
                }
                val rawEnrollSource = when {
                    isManual -> manualEndpoint
                    rawCleanIp != null -> rawCleanIp
                    else -> null
                }
                val enrollAddress = CoreConfig.formatEnrollAddress(rawEnrollSource)
                runCatching { android.system.Os.setenv("AETHER_ENROLL_ADDRESS", enrollAddress, true) }

                // Aether & WhiteAesther environment configuration (TLS Shaper & ECH)
                val tlsOptions = CoreConfig.getTlsOptions(this@GuardVpnService)
                if (tlsOptions.fragmentMode in setOf(TlsFragmentMode.RECORDS, TlsFragmentMode.COMPACT)) {
                    runCatching { android.system.Os.setenv("AETHER_HELLO_SHAPE", tlsOptions.fragmentMode.wireName, true) }
                } else {
                    runCatching { android.system.Os.unsetenv("AETHER_HELLO_SHAPE") }
                }
                if (tlsOptions.fragmentMode == TlsFragmentMode.CUSTOM) {
                    runCatching { android.system.Os.setenv("AETHER_MASQUE_H2_FRAGMENT_SIZE", tlsOptions.fragmentSize.trim(), true) }
                    runCatching { android.system.Os.setenv("AETHER_MASQUE_H2_FRAGMENT_DELAY", tlsOptions.fragmentDelay.trim(), true) }
                } else {
                    runCatching { android.system.Os.unsetenv("AETHER_MASQUE_H2_FRAGMENT_SIZE") }
                    runCatching { android.system.Os.unsetenv("AETHER_MASQUE_H2_FRAGMENT_DELAY") }
                }
                runCatching {
                    android.system.Os.setenv("AETHER_MASQUE_H2_FRAGMENT_SNI", if (tlsOptions.splitSni) "1" else "0", true)
                }
                if (tlsOptions.customEch && tlsOptions.echConfigList.isNotBlank()) {
                    runCatching { android.system.Os.setenv("AETHER_ECH", tlsOptions.echConfigList.trim(), true) }
                } else {
                    runCatching { android.system.Os.unsetenv("AETHER_ECH") }
                }

                val protoLower = currentProtocol.lowercase()
                if (protoLower in listOf("masque", "mim", "wom", "wg-over-masque")) {
                    runCatching {
                        val masqueTransport = CoreConfig.resolveMasqueTransport(this@GuardVpnService, currentProtocol)
                        if (masqueTransport == "h2") {
                            android.system.Os.setenv("AETHER_MASQUE_HTTP2", "1", true)
                        } else {
                            android.system.Os.unsetenv("AETHER_MASQUE_HTTP2")
                        }
                        // Force end-to-end data-plane round-trip validation before reporting CONNECTED
                        // so gateways that accept CONNECT-IP control frames but drop traffic (common on MCI)
                        // are rejected and rotated automatically.
                        android.system.Os.setenv("AETHER_MASQUE_DATA_CHECK", "1", true)
                        android.system.Os.unsetenv("AETHER_MASQUE_NO_DATA_CHECK")
                        val h2Frag = CoreConfig.resolveH2Fragmentation(this@GuardVpnService)
                        android.system.Os.setenv("AETHER_MASQUE_H2_FRAGMENT", if (h2Frag) "1" else "0", true)
                        android.system.Os.setenv("AETHER_API_FRAGMENT", if (h2Frag) "1" else "0", true)
                        android.system.Os.setenv("AETHER_MASQUE_STARTUP_SECS", "35", true)
                        android.system.Os.setenv("AETHER_MASQUE_VALIDATE_SECS", "15", true)
                        android.system.Os.setenv("AETHER_WG_VALIDATE_SECS", "15", true)
                        // turbo = take the first gateway that answers (every release
                        // up to v0.9.0). balanced waits to collect several and keep
                        // the fastest, which made each MASQUE connect noticeably slower.
                        android.system.Os.setenv("AETHER_SCAN", "turbo", true)
                        android.system.Os.setenv("AETHER_API_CAMO", "1", true)
                        android.system.Os.setenv("AETHER_MASQUE_H2_LARGE_WINDOWS", "1", true)
                        android.system.Os.setenv("AETHER_MASQUE_H2_SOCKET_TUNING", "1", true)
                        android.system.Os.setenv("AETHER_MASQUE_H2_SPEED_PICK", "1", true)
                        android.system.Os.setenv("AETHER_QUIC_TUNED", "1", true)
                        android.system.Os.unsetenv("AETHER_WG_PEER")
                        if (isManual && chosenEnrollIp != null) {
                            android.system.Os.setenv("AETHER_MASQUE_H2_PEER", chosenEnrollIp, true)
                            android.system.Os.setenv("AETHER_PEER", chosenEnrollIp, true)
                        } else {
                            android.system.Os.unsetenv("AETHER_MASQUE_H2_PEER")
                            android.system.Os.unsetenv("AETHER_PEER")
                        }
                    }
                } else if (protoLower in listOf("wireguard", "wg", "gool", "wow", "warp-in-warp", "wiw")) {
                    runCatching {
                        android.system.Os.unsetenv("AETHER_MASQUE_HTTP2")
                        android.system.Os.unsetenv("AETHER_MASQUE_H2_PEER")
                        android.system.Os.unsetenv("AETHER_MASQUE_DATA_CHECK")
                        android.system.Os.setenv("AETHER_WG_VALIDATE_SECS", "15", true)
                        if (chosenEnrollIp != null) {
                            android.system.Os.setenv("AETHER_PEER", chosenEnrollIp, true)
                            android.system.Os.setenv("AETHER_WG_PEER", chosenEnrollIp, true)
                        } else {
                            android.system.Os.unsetenv("AETHER_PEER")
                            android.system.Os.unsetenv("AETHER_WG_PEER")
                        }
                    }
                }
                if (MtuConfig.isCustom(this, MtuConfig.Method.WOM)) {
                    val mtu = MtuConfig.get(this, MtuConfig.Method.WOM).toString()
                    runCatching {
                        android.system.Os.setenv("AETHER_WOM_MTU", mtu, true)
                        android.system.Os.setenv("AETHER_MASQUE_MTU", mtu, true)
                    }
                }
                if (MtuConfig.isCustom(this, MtuConfig.Method.MASQUE)) {
                    val mtu = MtuConfig.get(this, MtuConfig.Method.MASQUE).toString()
                    runCatching { android.system.Os.setenv("AETHER_MASQUE_MTU", mtu, true) }
                }
                if (MtuConfig.isCustom(this, MtuConfig.Method.WIREGUARD)) {
                    val mtu = MtuConfig.get(this, MtuConfig.Method.WIREGUARD).toString()
                    runCatching { android.system.Os.setenv("AETHER_WG_MTU", mtu, true) }
                }
                if (MtuConfig.isCustom(this, MtuConfig.Method.WOW)) {
                    val mtu = MtuConfig.get(this, MtuConfig.Method.WOW).toString()
                    runCatching {
                        android.system.Os.setenv("AETHER_WG_MTU", mtu, true)
                        android.system.Os.setenv("AETHER_MASQUE_MTU", mtu, true)
                    }
                }

                sendStatus(STATUS_CONNECTING, "Starting $currentProtocol…", 20)
                ConnectionLog.record("Preparing $currentProtocol identity")

                // MSN-GUARD v3.5 + Aether v2.5.0 unified WARP data path:
                // 1) Migrate legacy v0.9.0 `uac-pow*.toml` identities and ensure valid
                //    `aether*.toml` credentials exist BEFORE dialing (using SHARD `--upstream`
                //    ONLY during `--register`, never on the live tunnel!).
                // 2) Run a carrier-resilient multi-rung connect ladder:
                //    - MASQUE/MIM/WOM: H2 IPv4 + Floating SNI rotation (unfragmented first,
                //      matching MSN-GUARD v3.5) -> H2 with flipped fragmentation + fresh scan
                //      -> H3 STUN/QUIC-v2 opener fallback.
                //    - WireGuard/WoW: `aggressive` obfuscation -> `gfw` + thorough fresh scan.
                // 3) Bridge TUN directly into HevEngine/ZeptunEngine (real kernel TUN fd,
                //    no AF_UNIX TunPacketFilter splice in front of Hev/Zeptun!).
                if (AetherCliProcessManager.isBinaryAvailable(this@GuardVpnService)) {
                    val warpMethod = MtuConfig.methodForProtocol(currentProtocol) ?: MtuConfig.Method.MASQUE
                    val warpMtu = MtuAutoScan.tunMtu(
                        this@GuardVpnService,
                        warpMethod,
                        MtuConfig.forWarpProtocol(this@GuardVpnService, currentProtocol),
                    )
                    val isMasqueProto = AetherWarpArgsBuilder.isMasqueBased(protoLower)
                    val isDualHop = protoLower in setOf("gool", "wow", "warp-in-warp", "wiw", "wom", "wg-over-masque", "mim", "masque-in-masque")
                    val initialTransport = CoreConfig.resolveMasqueTransport(this@GuardVpnService, currentProtocol)
                    val initialH2Frag = CoreConfig.resolveH2Fragmentation(this@GuardVpnService)

                    // Step 1: Migrate legacy v0.9.0 identities and register missing/invalid keys
                    // cleanly BEFORE dialing the live tunnel.
                    com.ahoura.asha_scanner_ip.core.aether.AetherKeyManager.migrateLegacyIdentities(this@GuardVpnService)
                    if (!com.ahoura.asha_scanner_ip.core.aether.AetherKeyManager.hasKeysFor(this@GuardVpnService, protoLower)) {
                        sendStatus(STATUS_CONNECTING, "Acquiring WARP credentials…", 15)
                        ConnectionLog.record("Identity: provisioning $protoLower credentials via AetherKeyManager")
                        val keysReady = com.ahoura.asha_scanner_ip.core.aether.AetherKeyManager.ensureKeysBlocking(
                            context = this@GuardVpnService,
                            protocol = protoLower,
                        ) { progressMsg ->
                            sendStatus(STATUS_CONNECTING, progressMsg, 22)
                        }
                        if (!keysReady) {
                            ConnectionLog.record(
                                "Identity: pre-registration did not complete (${com.ahoura.asha_scanner_ip.core.aether.AetherKeyManager.lastError}); " +
                                    "continuing so Aether CLI can attempt inline enrollment"
                            )
                        }
                    }

                    if (stopRequested.get()) {
                        if (reconnectRequested.get()) sendStatus(STATUS_CONNECTING, "Reconnecting…")
                        else sendStatus(STATUS_DISCONNECTED)
                        nativeExitWasUnexpected = false
                        return@execute
                    }

                    val listenPort = if (proxyMode) {
                        CoreConfig.proxyListenPort(this@GuardVpnService)
                    } else {
                        AetherCliProcessManager.allocateFreeLoopbackPort(CoreConfig.SOCKS_PORT)
                    }
                    val bindHost = if (proxyMode) {
                        CoreConfig.proxyBindHost(this@GuardVpnService)
                    } else {
                        "127.0.0.1"
                    }
                    val httpProxyAddr = if (proxyMode && bindHost != "127.0.0.1") {
                        "0.0.0.0:${CoreConfig.HTTP_PROXY_PORT}"
                    } else {
                        ""
                    }

                    val singleHopBudgetMs = 75_000L
                    val dualHopBudgetMs = 110_000L
                    val primaryBudgetMs = if (isDualHop) dualHopBudgetMs else singleHopBudgetMs

                    fun tryStartAether(
                        transportOverride: String,
                        waitMs: Long,
                        h2FragOverride: Boolean? = null,
                        fragmentSizeOverride: String? = null,
                        fragmentDelayOverride: String? = null,
                        scanModeOverride: String? = null,
                        quickReconnectOverride: Boolean? = null,
                        noizeOverride: String? = null,
                        expandSniFallbacks: Boolean = false,
                        startupSecsOverride: Int? = null,
                    ): Boolean {
                        val spec = AetherWarpArgsBuilder.fromContext(
                            context = this@GuardVpnService,
                            protocol = protoLower,
                            bindAddress = "$bindHost:$listenPort",
                            httpProxyAddress = httpProxyAddr,
                            transportOverride = transportOverride,
                            upstreamProxy = "",
                            mtu = warpMtu,
                            h2FragmentOverride = h2FragOverride,
                            fragmentSizeOverride = fragmentSizeOverride,
                            fragmentDelayOverride = fragmentDelayOverride,
                            scanModeOverride = scanModeOverride,
                            quickReconnectOverride = quickReconnectOverride,
                            noizeOverride = noizeOverride,
                            expandSniFallbacks = expandSniFallbacks,
                            startupSecsOverride = startupSecsOverride,
                        )
                        val cmd = AetherWarpArgsBuilder.build(spec)
                        ConnectionLog.record(
                            "Aether v2.5 start: proto=$protoLower transport=$transportOverride " +
                                "sni=${spec.masqueSni} mtu=$warpMtu customMtu=${spec.customMtu} " +
                                "h2Frag=${spec.h2Fragment} fragSz=${spec.fragmentSize.ifBlank { "default" }} " +
                                "scan=${spec.scanMode} qr=${spec.quickReconnect} " +
                                "noize=${spec.obfuscationProfile ?: "off"} bind=$bindHost:$listenPort"
                        )
                        return AetherCliProcessManager.start(
                            context = this@GuardVpnService,
                            args = cmd.args,
                            socksPort = listenPort,
                            extraEnv = cmd.env,
                            waitTimeoutMs = waitMs,
                            verifyDataFlow = true,
                        )
                    }

                    sendStatus(STATUS_CONNECTING, "Scanning gateways…", 35)
                    var aetherReady = false
                    if (isMasqueProto) {
                        val netKey = WarpTacticMemory.networkKey(this@GuardVpnService)
                        val tactics = WarpTacticMemory.orderedTactics(
                            preferredTransport = initialTransport,
                            preferredH2Fragment = initialH2Frag,
                            allowH3Fallback = protoLower == "masque",
                            rememberedTactic = WarpTacticMemory.remembered(this@GuardVpnService, netKey),
                        )
                        for ((tIdx, tactic) in tactics.withIndex()) {
                            if (stopRequested.get()) break
                            if (tIdx > 0) {
                                val pct = (45 + tIdx * 10).coerceAtMost(75)
                                ConnectionLog.record(
                                    "$currentProtocol previous tactic failed (${AetherCliProcessManager.lastError.take(80)}); " +
                                        "trying ${tactic.label}"
                                )
                                sendStatus(STATUS_CONNECTING, "Trying ${tactic.label}…", pct)
                                ConnectionStepsStore.note("Trying ${tactic.label}")
                            }
                            val isH3Tactic = tactic == WarpTacticMemory.Tactic.H3
                            aetherReady = tryStartAether(
                                transportOverride = tactic.transport,
                                waitMs = if (isH3Tactic) 42_000L else primaryBudgetMs,
                                h2FragOverride = tactic.h2Fragment,
                                fragmentSizeOverride = tactic.fragmentSize.ifEmpty { null },
                                fragmentDelayOverride = tactic.fragmentDelay.ifEmpty { null },
                                scanModeOverride = tactic.scanMode,
                                quickReconnectOverride = if (tIdx == 0) null else false,
                                expandSniFallbacks = true,
                                startupSecsOverride = if (isH3Tactic) 34 else if (isDualHop) 90 else 60,
                            )
                            if (aetherReady) {
                                WarpTacticMemory.recordSuccess(this@GuardVpnService, tactic, netKey)
                                break
                            }
                        }
                        // Ultimate recovery for strict Iranian carriers that blackhole all direct
                        // MASQUE/WOM handshakes: run HTTP/3 handshake via bundled DE helper, then
                        // QUIC connection migration moves traffic straight back to the user's line.
                        if (!aetherReady && !stopRequested.get() &&
                            AetherCliProcessManager.isHandshakeHelperAvailable(this@GuardVpnService)
                        ) {
                            ConnectionLog.record(
                                "$currentProtocol direct tactics failed; migrating HTTP/3 handshake via DE helper"
                            )
                            sendStatus(STATUS_CONNECTING, "Migrating handshake via DE…", 78)
                            ConnectionStepsStore.note("Migrating HTTP/3 handshake via DE")
                            val viaSpec = AetherWarpArgsBuilder.fromContext(
                                context = this@GuardVpnService,
                                protocol = protoLower,
                                bindAddress = "$bindHost:$listenPort",
                                httpProxyAddress = httpProxyAddr,
                                transportOverride = "h3",
                                upstreamProxy = "",
                                mtu = warpMtu,
                                scanModeOverride = "balanced",
                                quickReconnectOverride = false,
                                expandSniFallbacks = true,
                                startupSecsOverride = 45,
                            )
                            val viaCmd = AetherWarpArgsBuilder.build(viaSpec)
                            aetherReady = AetherCliProcessManager.start(
                                context = this@GuardVpnService,
                                args = viaCmd.args + listOf("--handshake-via", "DE"),
                                socksPort = listenPort,
                                extraEnv = viaCmd.env,
                                waitTimeoutMs = 85_000L,
                                verifyDataFlow = true,
                            )
                        }
                    } else {
                        aetherReady = tryStartAether(
                            transportOverride = initialTransport,
                            waitMs = primaryBudgetMs,
                            h2FragOverride = null,
                            expandSniFallbacks = false,
                            startupSecsOverride = if (isDualHop) 90 else 60,
                        )
                    }
                    if (!aetherReady && !isMasqueProto && !stopRequested.get()) {
                        // WireGuard / classic WoW automatic recovery: try strict `gfw` noise
                        // with thorough fresh scan (drops stale cached gateway).
                        ConnectionLog.record(
                            "$currentProtocol pass 1 failed (${AetherCliProcessManager.lastError.take(80)}); " +
                                "retrying with gfw obfuscation + fresh scan"
                        )
                        sendStatus(STATUS_CONNECTING, "Retrying with GFW obfuscation…", 52)
                        aetherReady = tryStartAether(
                            transportOverride = initialTransport,
                            waitMs = primaryBudgetMs,
                            scanModeOverride = "thorough",
                            quickReconnectOverride = false,
                            noizeOverride = "gfw",
                        )
                    }

                    if (!aetherReady) {
                        val detail = AetherCliProcessManager.lastError
                            .ifBlank { "Could not connect $currentProtocol" }
                        if (stopRequested.get()) {
                            if (reconnectRequested.get()) sendStatus(STATUS_CONNECTING, "Reconnecting…")
                            else sendStatus(STATUS_DISCONNECTED)
                        } else {
                            ConnectionLog.record("Aether v2.5 failed: $detail")
                            if (!willAutoReconnect()) sendStatus(STATUS_FAILED, detail)
                        }
                        nativeExitWasUnexpected = false
                        return@execute
                    }

                    if (proxyMode) {
                        TunnelStatus.isProxyMode = true
                        TunnelStatus.isNativeTunMode = false
                        activeSocksPort = listenPort
                        ConnectionLog.record(
                            "SOCKS proxy mode — $currentProtocol ready on $bindHost:$listenPort"
                        )
                        sendStatus(STATUS_CONNECTED)
                        repostNotification()
                        startWatchdog()
                        val exitCode = AetherCliProcessManager.awaitExit()
                        nativeExitWasUnexpected = !stopRequested.get()
                        if (exitCode != 0 && !stopRequested.get()) {
                            val detail = AetherCliProcessManager.lastError
                                .ifBlank { "Tunnel exited with code $exitCode" }
                            ConnectionLog.record("Aether proxy exited: $detail")
                            if (!willAutoReconnect()) sendStatus(STATUS_FAILED, detail)
                        } else if (stopRequested.get()) {
                            if (reconnectRequested.get()) sendStatus(STATUS_CONNECTING, "Reconnecting…")
                            else sendStatus(STATUS_DISCONNECTED)
                        }
                        return@execute
                    }

                    // VPN MODE: establish TUN and bridge to 127.0.0.1:SOCKS_PORT via
                    // TunEngineManager (HevEngine mapdns 198.18.0.2 default, Zeptun, or Legacy).
                    val address = Tun2SocksManager.selectPrivateAddress()
                    val useHev = TunEnginePref.isHev(this@GuardVpnService)
                    val engineLabel = TunEngineManager.current(this@GuardVpnService).label
                    ConnectionLog.record(
                        "Aether v2.5 verified — establishing TUN (MTU $warpMtu, engine=$engineLabel)"
                    )
                    val warpBuilder = Builder()
                        .setSession("Asha Guard")
                        .setMtu(warpMtu)
                        .addAddress(address.ipAddress, address.prefixLength)
                        .addRoute("0.0.0.0", 0)
                        .addRoute(address.subnet, address.prefixLength)
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        warpBuilder.setMetered(false)
                    }
                    if (useHev) {
                        warpBuilder.addDnsServer(HevEngine.MAP_DNS_ADDRESS)
                    } else {
                        warpBuilder
                            .addDnsServer(address.router)
                            .addDnsServer("1.1.1.1")
                            .addDnsServer("8.8.8.8")
                    }
                    val establishedTun = warpBuilder
                        .applyLanAccess(tun = address)
                        .applyIranBypass()
                        .applySplitTunneling()
                        .establish() ?: run {
                        val needsPrep = VpnService.prepare(this@GuardVpnService) != null
                        error(
                            if (needsPrep) "VPN permission required or revoked by Android"
                            else "Android could not establish the VPN interface"
                        )
                    }
                    tun = establishedTun
                    vpnModeActive.set(true)
                    TunnelStatus.isNativeTunMode = false
                    TunnelStatus.isProxyMode = false
                    activeSocksPort = listenPort

                    // Pass the real kernel TUN fd directly to HevEngine / ZeptunEngine (matching
                    // MSN-GUARD v3.5 & ZedSecure — no AF_UNIX TunPacketFilter socketpair!).
                    val targetWarpTun = if (useHev) {
                        establishedTun
                    } else {
                        applyGuardPacketFilterFlags()
                        TunPacketFilter.attach(establishedTun, warpMtu)
                    }
                    val bridged = TunEngineManager.start(
                        this@GuardVpnService,
                        targetWarpTun,
                        listenPort,
                        mtu = warpMtu,
                    )
                    if (targetWarpTun !== establishedTun) runCatching { targetWarpTun.close() }
                    if (!bridged) {
                        TunPacketFilter.stop()
                        AetherCliProcessManager.stop()
                        error(Tun2SocksManager.lastError.ifBlank { "Could not start whole-device routing" })
                    }

                    val selectedEp = AetherCliProcessManager.lastSelectedEndpoint
                    if (selectedEp.isNotBlank()) {
                        ConnectionLog.record("Selected endpoint: $selectedEp")
                    }
                    sendStatus(STATUS_CONNECTED)
                    repostNotification()
                    startHevTrafficPolling()
                    startWatchdog()

                    val exitCode = AetherCliProcessManager.awaitExit()
                    stopTrafficPolling()
                    TunEngineManager.stopAll()
                    TunPacketFilter.stop()
                    val diedOnItsOwn = !stopRequested.get()
                    if (exitCode != 0 && !stopRequested.get()) {
                        val detail = AetherCliProcessManager.lastError
                            .ifBlank { "Tunnel exited with code $exitCode" }
                        ConnectionLog.record("Aether v2.5 exited: $detail")
                        if (!willAutoReconnect()) sendStatus(STATUS_FAILED, detail)
                    } else if (stopRequested.get()) {
                        if (reconnectRequested.get()) sendStatus(STATUS_CONNECTING, "Reconnecting…")
                        else sendStatus(STATUS_DISCONNECTED)
                    } else {
                        ConnectionLog.record("Aether v2.5 stopped unexpectedly")
                        if (!willAutoReconnect()) sendStatus(STATUS_FAILED, "Tunnel stopped unexpectedly")
                    }
                    nativeExitWasUnexpected = diedOnItsOwn
                    return@execute
                }

                NativeCore.attach(this)

                // SOCKS TUNNEL TYPE on a WARP transport: no TUN, no consent, no
                // tun2socks. The core runs its userspace netstack and publishes the
                // listener itself — `startProxy` is the same entry point the chain's
                // outer leg uses, so this is a mode switch, not a new data path.
                //
                // Everything the VPN branch below gets for free from `establish()`
                // and the core's own CONNECTED event has to be arranged here instead,
                // in the order the UI depends on:
                //  * isProxyMode, or TunnelStatus.isActive() reads false over a
                //    working proxy and MainActivity.socksPort() quotes 1819 instead
                //    of the user's port.
                //  * isNativeTunMode stays FALSE: it means "the core owns a TUN and
                //    has no listener", which is the opposite of this mode, and the
                //    health check reads it to decide whether to dial 127.0.0.1.
                //  * the watchdog, armed before the blocking call.
                if (proxyMode) {
                    val port = CoreConfig.proxyListenPort(this@GuardVpnService)
                    val host = CoreConfig.proxyBindHost(this@GuardVpnService)
                    if (currentProtocol.lowercase() in listOf("wom", "wg-over-masque")) {
                        isWomActive = true
                        val bridgeConfig = CoreConfig.toBridgeConfig(
                            this@GuardVpnService,
                            "wom",
                            mode = "proxy",
                            cleanIpOverride = chosenEnrollIp,
                            listenPort = port,
                        )
                        val prep = NativeAetherBridge.prepare(bridgeConfig).getOrThrow()
                        TunnelStatus.isProxyMode = true
                        TunnelStatus.isNativeTunMode = false
                        ConnectionLog.record(
                            "SOCKS proxy mode — no VPN interface; $currentProtocol will listen on $host:$port"
                        )
                        if (host != "127.0.0.1") {
                            ConnectionLog.record(
                                "LAN sharing on: SOCKS $port and HTTP ${CoreConfig.HTTP_PROXY_PORT} " +
                                    "are reachable from the local network"
                            )
                            ConnectionLog.record("LAN survey: " + CoreConfig.describeLocalNetworks(this@GuardVpnService))
                        }
                        sendStatus(STATUS_CONNECTING, "Starting $currentProtocol…")
                        startWatchdog()
                        val listener = NativeEngineListener {
                            ConnectionLog.record("WOM SOCKS listener ready on $host:$port")
                            sendStatus(STATUS_CONNECTED)
                        }
                        val res = NativeAetherBridge.run(bridgeConfig, prep.peer, -1, listener)
                        nativeExitWasUnexpected = !stopRequested.get()
                        if (!res.ok && !stopRequested.get()) {
                            val detail = res.error ?: "WOM proxy tunnel exited"
                            ConnectionLog.record("SOCKS proxy tunnel exited: $detail")
                            if (!willAutoReconnect()) sendStatus(STATUS_FAILED, detail)
                        } else if (stopRequested.get()) {
                            if (reconnectRequested.get()) {
                                sendStatus(STATUS_CONNECTING, "Reconnecting…")
                            } else {
                                sendStatus(STATUS_DISCONNECTED)
                            }
                        } else if (!willAutoReconnect()) {
                            sendStatus(STATUS_FAILED, "Tunnel stopped unexpectedly")
                        }
                        return@execute
                    }
                    NativeCore.prepare(effectiveConfig)
                    TunnelStatus.isProxyMode = true
                    TunnelStatus.isNativeTunMode = false
                    ConnectionLog.record(
                        "SOCKS proxy mode — no VPN interface; $currentProtocol will listen on $host:$port"
                    )
                    if (host != "127.0.0.1") {
                        ConnectionLog.record(
                            "LAN sharing on: SOCKS $port and HTTP ${CoreConfig.HTTP_PROXY_PORT} " +
                                "are reachable from the local network"
                        )
                        ConnectionLog.record("LAN survey: " + CoreConfig.describeLocalNetworks(this@GuardVpnService))
                    }
                    sendStatus(STATUS_CONNECTING, "Starting $currentProtocol…")
                    // CONNECTED is not sent from here: the core emits it from
                    // mark_ready() once a data plane exists, and onEvent forwards it.
                    // Announcing it now would be the fake-connected bug again — the
                    // listener binds before the tunnel is verified.
                    startWatchdog()
                    // Blocks until the core exits, exactly like the VPN branch's
                    // NativeCore.start below.
                    val proxyResult = NativeCore.startProxy(effectiveConfig)
                    // Teardown is NOT done here. `return@execute` from inside a try
                    // still runs the shared `finally`, so detaching, flushing the
                    // counters and deciding between reconnect and stopSelf all happen
                    // there once. Doing any of it here as well is what would
                    // double-schedule the reconnect: the finally re-reads
                    // nativeExitWasUnexpected and would fire a second attempt at a
                    // tunnel that is already coming back up.
                    nativeExitWasUnexpected = !stopRequested.get()
                    if (proxyResult != 0 && !stopRequested.get()) {
                        val detail = NativeCore.lastError()
                            .ifBlank { "Tunnel exited with code $proxyResult" }
                        ConnectionLog.record("SOCKS proxy tunnel exited: $detail")
                        if (!willAutoReconnect()) sendStatus(STATUS_FAILED, detail)
                    } else if (stopRequested.get()) {
                        // Not under a quick reconnect: MainActivity's DISCONNECTED
                        // branch would paint "Not connected" and the tile would flip
                        // inactive for one blink before the restart's own CONNECTING
                        // arrived. Reported the way scheduleAutoReconnect reports the
                        // same situation — the app is working on it, so say that
                        // instead of claiming the session ended.
                        if (reconnectRequested.get()) {
                            sendStatus(STATUS_CONNECTING, "Reconnecting…")
                        } else {
                            sendStatus(STATUS_DISCONNECTED)
                        }
                    } else if (!willAutoReconnect()) {
                        sendStatus(STATUS_FAILED, "Tunnel stopped unexpectedly")
                    }
                    return@execute
                }

                // VPN MODE: the Rust core binds the Android TUN directly.
                val isWom = currentProtocol.lowercase() in listOf("wom", "wg-over-masque")
                val bridgeConfig: String?
                val preparedWomPeer: String?
                val addresses: NativeCore.TunnelAddresses

                if (isWom) {
                    isWomActive = true
                    bridgeConfig = CoreConfig.toBridgeConfig(
                        this@GuardVpnService,
                        "wom",
                        mode = "tun",
                        cleanIpOverride = chosenEnrollIp,
                    )
                    val prep = NativeAetherBridge.prepare(bridgeConfig).getOrThrow()
                    preparedWomPeer = prep.peer
                    addresses = NativeCore.TunnelAddresses(
                        ipv4 = prep.ipv4,
                        ipv6 = prep.ipv6,
                    )
                } else {
                    bridgeConfig = null
                    preparedWomPeer = null
                    addresses = NativeCore.prepare(effectiveConfig)
                    runCatching { android.system.Os.unsetenv("AETHER_REPROVISION") }
                }

                if (addresses.organization.isNotBlank()) {
                    ConnectionLog.record("Zero Trust organization ${addresses.organization}")
                }
                ConnectionLog.record("Creating Android VPN interface")
                val warpMtu = MtuConfig.forWarpProtocol(this@GuardVpnService, currentProtocol)
                ConnectionLog.record("MTU: $warpMtu for $currentProtocol")
                val quicBlock = prefs.getBoolean("guard_quic_block", false)
                val webRtcBlock = prefs.getBoolean("guard_webrtc_block", false)
                val ipv6Block = prefs.getBoolean("guard_ipv6_block", false)
                val dnsSinkhole = prefs.getBoolean("guard_dns_sinkhole", false)
                val allowIpv6 = !ipv6Block
                val establishedTun = runCatching {
                    Builder()
                        .setSession("Asha Guard")
                        .setMtu(warpMtu)
                        // Never advertise IPv6 address/route or IPv6 DNS (2606:4700:4700::1111)
                        // when guard_ipv6_block is ON — otherwise Android sends DNS & TCP over IPv6
                        // straight into TunPacketFilter's silent DROP blackhole.
                        .applyTunnelAddresses(addresses, warpMtu, allowIpv6 = allowIpv6)
                        .applyDns(effectiveConfig, addresses, warpMtu, allowIpv6 = allowIpv6)
                        .applyGatewayProxy(effectiveConfig, addresses)
                        .applyLanAccess(addresses)
                        .applyIranBypass()
                        .applySplitTunneling()
                        // applySplitTunneling() handles app exclusion per mode.
                        .establish()
                }.getOrElse { ex ->
                    Log.e(LOG_TAG, "Failed to establish VPN interface: ${ex.message}", ex)
                    error(ex.message ?: "Android could not establish the VPN interface")
                } ?: run {
                    val needsPrep = VpnService.prepare(this@GuardVpnService) != null
                    error(
                        if (needsPrep) "VPN permission required or revoked by Android"
                        else "Android could not establish the VPN interface"
                    )
                }
                tun = establishedTun
                TunPacketFilter.applyFlags(
                    sinkhole = dnsSinkhole,
                    webRtc = webRtcBlock,
                    quic = quicBlock,
                    ipv6 = ipv6Block,
                )
                val filteredTun = TunPacketFilter.attach(establishedTun, warpMtu, nonBlockingEngine = false)
                val handoff = trackTunnel(filteredTun)
                ConnectionLog.record("Scanning gateways for VPN")
                sendStatus(STATUS_CONNECTING, "Scanning gateways…", 35)
                // The Rust core is about to bind this TUN fd directly, which
                // means no local SOCKS listener will exist for this session.
                // The UI health check must go direct, not via 127.0.0.1.
                TunnelStatus.isNativeTunMode = true

                val result = if (isWom) {
                    val rawFd = handoff.take()
                    val listener = NativeEngineListener {
                        ConnectionLog.record("WOM VPN engine ready")
                        sendStatus(STATUS_CONNECTED)
                    }
                    val res = NativeAetherBridge.run(bridgeConfig!!, preparedWomPeer!!, rawFd, listener)
                    if (res.ok) 0 else 1
                } else {
                    NativeCore.start(effectiveConfig, filteredTun.fd)
                }

                // Did the tunnel end on its own, i.e. without the user asking?
                // That is the case auto-reconnect exists for, and it has to be
                // decided here where the exit reason is still known.
                val diedOnItsOwn = !stopRequested.get()
                if (result != 0 && !stopRequested.get()) {
                    val detail = if (isWom) "WOM tunnel exited"
                    else NativeCore.lastError().ifBlank { "Tunnel exited with code $result" }
                    if (currentProtocol.lowercase() in listOf("masque", "mim") &&
                        (detail.contains("re-register", ignoreCase = true) ||
                            detail.contains("alert 49", ignoreCase = true) ||
                            detail.contains("access_denied", ignoreCase = true))
                    ) {
                        // Only an identity rejection invalidates the cached gateways.
                        // Purging on every exit (a drop, a network change) forced the
                        // next connect — endpoint_discovery = cache — into a cold scan.
                        CoreConfig.purgeMasqueCache(this@GuardVpnService)
                        runCatching { android.system.Os.setenv("AETHER_REPROVISION", "1", true) }
                    }
                    ConnectionLog.record("Native tunnel exited: $detail")
                    if (!willAutoReconnect()) sendStatus(STATUS_FAILED, detail)
                } else if (stopRequested.get()) {
                    // Same as the SOCKS branch above: no DISCONNECTED under a pending
                    // reconnect, or the UI blinks "Not connected" mid-restart.
                    if (reconnectRequested.get()) {
                        sendStatus(STATUS_CONNECTING, "Reconnecting…")
                    } else {
                        sendStatus(STATUS_DISCONNECTED)
                    }
                } else {
                    ConnectionLog.record("Native tunnel stopped unexpectedly")
                    if (!willAutoReconnect()) sendStatus(STATUS_FAILED, "Tunnel stopped unexpectedly")
                }
                nativeExitWasUnexpected = diedOnItsOwn
            } catch (error: Exception) {
                closePendingTunnel()
                if (isWomActive) {
                    NativeAetherBridge.cancelPrepare()
                    NativeAetherBridge.stop()
                    isWomActive = false
                }
                val isCancelled = stopRequested.get() ||
                    userInitiatedStop.get() ||
                    error is java.util.concurrent.CancellationException ||
                    error.message?.contains("cancelled", ignoreCase = true) == true

                if (isCancelled) {
                    ConnectionLog.record("Tunnel preparation cancelled")
                    if (reconnectRequested.get()) {
                        sendStatus(STATUS_CONNECTING, "Reconnecting…")
                    } else {
                        sendStatus(STATUS_DISCONNECTED)
                    }
                } else {
                    val detail = if (currentProtocol.lowercase() in listOf("wom", "wg-over-masque")) {
                        error.message ?: "WOM tunnel failed"
                    } else {
                        NativeCore.lastError().ifBlank { error.message ?: "Tunnel setup failed" }
                    }
                    Log.e(LOG_TAG, "Tunnel failed: $detail", error)
                    sendStatus(STATUS_FAILED, detail)
                }
                // A setup failure is not a dropped tunnel: there is nothing to
                // restore, and retrying a config Android or the core rejected
                // would loop. Reported and left to the user.
                nativeExitWasUnexpected = false
            } finally {
                stopTrafficPolling()
                TunEngineManager.stopAll()
                AetherCliProcessManager.stop()
                TunPacketFilter.stop()
                closePendingTunnel()
                if (isWomActive) {
                    NativeAetherBridge.stop()
                    NativeAetherBridge.cancelPrepare()
                    isWomActive = false
                }
                NativeCore.detach()
                runCatching { android.system.Os.unsetenv("AETHER_ENROLL_ADDRESS") }
                runCatching { android.system.Os.unsetenv("AETHER_ECH") }
                runCatching { android.system.Os.unsetenv("AETHER_HELLO_SHAPE") }
                runCatching { android.system.Os.unsetenv("AETHER_MASQUE_H2_FRAGMENT_SIZE") }
                runCatching { android.system.Os.unsetenv("AETHER_MASQUE_H2_FRAGMENT_DELAY") }
                runCatching { android.system.Os.unsetenv("AETHER_MASQUE_H2_FRAGMENT_SNI") }
                runCatching { android.system.Os.unsetenv("AETHER_SOCKS_PROXY") }
                runCatching { android.system.Os.unsetenv("AETHER_UPSTREAM") }
                runCatching { android.system.Os.unsetenv("AETHER_API_FRAGMENT") }
                runCatching { android.system.Os.unsetenv("AETHER_MASQUE_HTTP2") }
                runCatching { android.system.Os.unsetenv("AETHER_MASQUE_DATA_CHECK") }
                runCatching { android.system.Os.unsetenv("AETHER_MASQUE_H2_FRAGMENT") }
                runCatching { android.system.Os.unsetenv("AETHER_MASQUE_STARTUP_SECS") }
                runCatching { android.system.Os.unsetenv("AETHER_MASQUE_VALIDATE_SECS") }
                runCatching { android.system.Os.unsetenv("AETHER_WG_VALIDATE_SECS") }
                runCatching { android.system.Os.unsetenv("AETHER_SCAN") }
                runCatching { android.system.Os.unsetenv("AETHER_API_CAMO") }
                runCatching { android.system.Os.unsetenv("AETHER_MASQUE_H2_LARGE_WINDOWS") }
                runCatching { android.system.Os.unsetenv("AETHER_MASQUE_H2_SOCKET_TUNING") }
                runCatching { android.system.Os.unsetenv("AETHER_MASQUE_H2_SPEED_PICK") }
                runCatching { android.system.Os.unsetenv("AETHER_QUIC_TUNED") }
                runCatching { android.system.Os.unsetenv("AETHER_PEER") }
                runCatching { android.system.Os.unsetenv("AETHER_MASQUE_H2_PEER") }
                runCatching { android.system.Os.unsetenv("AETHER_WG_PEER") }
                runCatching { android.system.Os.unsetenv("AETHER_MASQUE_MTU") }
                runCatching { android.system.Os.unsetenv("AETHER_WG_MTU") }
                runCatching { android.system.Os.unsetenv("AETHER_WOM_MTU") }
                stopProvisioningShard()
                vpnModeActive.set(false)
                TunnelStatus.isNativeTunMode = false
                // Cleared for the SOCKS branch above, which is the only thing that
                // sets it on this path. Left set, the UI would keep reporting an
                // active proxy — TunnelStatus.isActive() ORs this in — after the
                // core had already exited.
                TunnelStatus.isProxyMode = false
                // The native tunnel can end without stopTunnel() ever running —
                // the core exiting on its own, or the kill-switch branch below,
                // both land here instead. stopTunnel() is where the monthly
                // counters are normally persisted, so without this the traffic
                // since the last 60-second flush was lost on exactly the paths
                // that end a session unexpectedly.
                flushMonthlyTraffic()
                // The kill switch is a VPN-mode concept: it works by establishing a
                // TUN with no routes so nothing can leave the device. In SOCKS mode no
                // TUN was ever created and nothing is routed implicitly, so there is
                // no leak to seal — and building one here would put up a VPN the user
                // never consented to in this session.
                val killSwitch = killSwitchArmed()
                tun?.close()
                tun = null
                connected.set(false)
                if (generation != sessionGeneration) {
                    // A newer session already owns the service. This is the shape a
                    // Reconnect takes on MASQUE/WireGuard/WoW: the core we were
                    // waiting on exits AFTER the restart has begun, so anything this
                    // block does to the lifecycle lands on somebody else's session.
                    // Before, it called stopSelf() here and the notification's
                    // Reconnect read as Disconnect.
                    //
                    // Checked before the kill switch on purpose: arming a route-less
                    // blocking TUN would break the session that is currently coming
                    // up, which is the worse of the two failures.
                    ConnectionLog.record("Previous core exited under a newer session; lifecycle untouched")
                } else if (reconnectRequested.compareAndSet(true, false)) {
                    // A restart is scheduled but has not run yet (the settle delay, or
                    // still waiting for isRunning() to go false). Same conclusion as
                    // above: leave the foreground service and the VPN consent alive
                    // for it. Consumed, so a restart that never arrives cannot leave
                    // the latch stuck on.
                    ConnectionLog.record("Core exited for a quick reconnect; service kept alive")
                } else if (killSwitch && !stopRequested.get()) {
                    sendStatus(STATUS_FAILED, "Kill switch active — tunnel dropped")
                    // `killSwitch` was read at the top of this block, before
                    // proxyMode could be cleared — pass it rather than asking again.
                    sealWithKillSwitch(killSwitch)
                } else if (nativeExitWasUnexpected && willAutoReconnect()) {
                    // The core died on its own and the user still wants to be
                    // connected. Keep the foreground service alive so the retry
                    // does not need a fresh VPN consent dialog.
                    nativeExitWasUnexpected = false
                    scheduleAutoReconnect("the tunnel dropped")
                } else if (paused.get()) {
                    // The user paused from the notification. The tunnel is being torn
                    // down deliberately and the foreground service is meant to
                    // survive it, but this thread's own teardown cannot tell that
                    // from a real failure: stopTunnel(notify=false,
                    // teardownService=false) leaves no trace on any latch the
                    // branches above read (stopRequested is a per-session flag that
                    // startTunnel clears, and reconnectRequested is false because a
                    // pause is not a retry). Without this branch the final else
                    // stopForeground()+stopSelf() would run and take the
                    // notification with it — exactly what a pause must not do.
                    nativeExitWasUnexpected = false
                    ConnectionLog.record("Core exited for a pause; notification kept")
                } else {
                    nativeExitWasUnexpected = false
                    stopForeground(STOP_FOREGROUND_REMOVE)
                    stopSelf()
                }
            }
        }
        } catch (e: Exception) {
            ConnectionLog.record("NativeCore worker dispatch failed: ${e.message}")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }


    private fun stopTunnel(notify: Boolean = true, teardownService: Boolean = true) {
        stopRequested.set(true)
        sessionEstablished.set(false)
        // The watchdog must go first: it is what turns a teardown into a
        // reconnect, and leaving it armed while we dismantle the data path would
        // make it fire on the wreckage of a session that is deliberately ending.
        stopWatchdog()
        stopTorProgressPolling()
        // The traffic counters are only flushed to disk on a slow timer while
        // running, so an ordinary disconnect must persist the remainder here or
        // the last minute of the session would be lost from the monthly total.
        flushMonthlyTraffic()
        // Clear the session stamp here, not in sendStatus: the reconnect path and
        // onDestroy both call stopTunnel(notify = false), so relying on the
        // DISCONNECTED broadcast left connectedSince set and the next session's
        // timer resumed the old elapsed time instead of restarting at zero.
        connectedSince = 0L
        // No tunnel, no exit address. Leaving it set would let the next UI start
        // paint a dead tunnel's exit as if it were live.
        lastExitIp = ""
        // Disarm the escalation ladder before anything else: a pending timer that
        // fires after teardown would resurrect Psiphon on a dead TUN.
        ladderActive.set(false)
        cancelLadderTimer()
        // A stale region phase would apply the country filter to the *next*
        // connect's first attempt even after the user set the picker back to Auto.
        regionPhase = false
        // Order matters: stop routing first so no more packets enter a tunnel
        // that is being torn down, then stop Psiphon/Aether itself.
        TunEngineManager.stopAll()
        TunPacketFilter.stop()
        stopTrafficPolling()
        TorManager.stop()
        LanternEngine.cancelConnect()
        LanternEngine.disconnectAsync()
        stopPsiphonTunnel()
        AetherCliProcessManager.stop()
        NativeCore.stop()
        if (isWomActive || NativeAetherBridge.isLoaded) {
            NativeAetherBridge.stop()
            NativeAetherBridge.cancelPrepare()
            isWomActive = false
        }
        closePendingTunnel()
        TunnelStatus.isNativeTunMode = false
        ConnectionStepsStore.reset()
        // Unconditional, like isNativeTunMode above: this flag is what keeps
        // isActive() true, so leaving it set after a teardown would make the UI
        // claim a proxy is up forever. Cleared for every path, including the ones
        // that never entered proxy mode (where it is already false).
        TunnelStatus.isProxyMode = false

        if (psiphonVpnMode || proxyMode) {
            // Psiphon owns the service lifecycle in both of its modes now that the
            // Rust core is out of the data path, so tear down here.
            //
            // Proxy mode shares this branch on purpose: stopPsiphonTunnel() above is
            // what closes the user's listener, and everything below it is either a
            // no-op there (tun is null, chain flags are false) or required (clearing
            // the flags, dropping `connected`, stopping the service). A separate
            // branch would be a second copy of the same teardown, free to drift.
            //
            // This also covers Psiphon-over-WARP: NativeCore.stop() above ends the
            // outer WARP leg, and chainMode must be cleared here so the next
            // buildPsiphonConfig() does not attach an UpstreamProxyURL pointing at
            // a listener that no longer exists.
            NativeCore.detach()
            chainMode = false
            psiphonChained = false
            chainOuterCommitted = false
            vpnModeActive.set(false)
            // Cleared with the rest of the per-session Psiphon state. It used to be
            // left set, which was harmless only because nothing read it after
            // teardown — recordWorkingPlainTransport() now does, and a stale `true`
            // would make every later plain MASQUE/WireGuard session look like a
            // Psiphon one and never record the transport that actually worked.
            psiphonVpnMode = false
            psiphonVpnActivated = false
            // Cleared here too, so a session that ends leaves the flag matching
            // reality. startTunnel() latches it again from the preference on the way
            // in, so a reconnect still honours whatever the user has set now.
            proxyMode = false
            tun?.close()
            tun = null
            connected.set(false)
            if (notify) sendStatus(STATUS_DISCONNECTED)
            // A reconnect re-enters startTunnel() on the worker thread, so the
            // service must survive; only a real disconnect stops it.
            if (teardownService) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            return
        }

        if (currentProtocol.contains("LANTERN")) {
            synchronized(lanternLifecycleLock) {
                LanternEngine.cancelConnect()
                LanternEngine.disconnectAsync()
                vpnModeActive.set(false)
                tun?.close()
                tun = null
                connected.set(false)
            }
            if (notify) sendStatus(STATUS_DISCONNECTED)
            if (teardownService) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            return
        }

        if (currentProtocol.contains("SHARD")) {
            // Front-end before the process: it holds sockets on xray's port, and
            // tearing xray down first would leave every association reading from a
            // dead upstream. Tun2SocksManager.stop() above already stopped feeding it.
            ShardSocksFront.stop()
            ShardManager.stop()
            shardRotations = 0
            shardStrikes = 0
            shardLastTx = -1L
            shardLastRx = -1L
            vpnModeActive.set(false)
            tun?.close()
            tun = null
            connected.set(false)
            if (notify) sendStatus(STATUS_DISCONNECTED)
            if (teardownService) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            return
        }

        if (currentProtocol.contains("TOR")) {
            // Tor owns its own lifecycle the same way: everything to unwind lives in
            // TorManager/Tun2SocksManager, both already stopped above. All that is
            // left is the outer leg's bookkeeping, the TUN and the service.
            if (chainMode) {
                // Tor over WARP did attach the core, so it must detach — unlike the
                // unchained Tor path, where attach/detach never ran. NativeCore.stop()
                // above already ended the outer leg; without the detach the next
                // connect starts with a core still bound to a dead service.
                NativeCore.detach()
                chainMode = false
                psiphonChained = false
                chainOuterCommitted = false
            }
            vpnModeActive.set(false)
            tun?.close()
            tun = null
            connected.set(false)
            if (notify) sendStatus(STATUS_DISCONNECTED)
            if (teardownService) {
                stopForeground(STOP_FOREGROUND_REMOVE)
                stopSelf()
            }
            return
        }

        connected.set(false)
        if (notify) sendStatus(STATUS_DISCONNECTED)
        // Native wireguard/masque/gool/chain path. The worker that called
        // NativeCore.start() normally reaches its own stopForeground+stopSelf
        // when the core exits — but the newer cores keep start() alive through
        // their INTERNAL quick-reconnect, and a user disconnect could hang
        // forever behind it ("app still running in background, must force
        // stop"). Everything user-visible is already down above (routing,
        // Psiphon, engines, TUN closed); so end the service here, the same way
        // the Psiphon/SHARD/Tor branches do. The worker's late finally is
        // fully guarded against a stop-requested session.
        vpnModeActive.set(false)
        NativeCore.detach()
        tun?.close()
        tun = null
        if (teardownService) {
            foregroundPosted = false
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    private fun rebuildKillSwitchVpn() {
        try {
            tun?.close()
            tun = Builder()
                .setSession("Asha Guard — Kill Switch")
                .setMtu(1280)
                .addAddress("100.64.0.1", 32)
                .addRoute("0.0.0.0", 0)
                .addRoute("::", 0)
                .addDnsServer("1.1.1.1")
                // Two things this buys, and both are needed:
                //
                //  * Our own package comes off the blackhole (every mode of
                //    applySplitTunneling either excludes us explicitly or leaves us
                //    out by default). Without it the switch also seals the reconnect
                //    that is supposed to end the outage: xray, Tor and Psiphon dial
                //    from our UID, and NativeCore.prepare() talks to the gateway
                //    before any TUN exists.
                //  * The blackhole inherits the user's Split choice. In INCLUDE mode
                //    only the apps that were being tunnelled get blocked; apps the
                //    user deliberately kept off the tunnel were never protected by it,
                //    so cutting them off would be a failure the switch never promised.
                .applySplitTunneling()
                .establish()
            ConnectionLog.record("Kill switch VPN active; all traffic blocked")
        } catch (e: Exception) {
            Log.e(LOG_TAG, "Kill switch rebuild failed: ${e.message}")
            stopForeground(STOP_FOREGROUND_REMOVE)
            stopSelf()
        }
    }

    /**
     * Put the blocking TUN up because a tunnel that WAS carrying traffic went away.
     *
     * Only a drop arms this — never a first connect that failed. A user who taps
     * Connect on a hostile network, gets a failure and then finds their internet
     * dead would read that as the app breaking the device, and no traffic was ever
     * protected in that case, so there is nothing to seal.
     *
     * [killSwitchSealed] latches so the seal survives the retries: a failed retry
     * used to end the service, which took the blocking TUN down with it and let
     * traffic back onto the carrier link — the leak this exists to prevent.
     *
     * [armed] exists because [killSwitchArmed] reads `proxyMode`, and [stopTunnel]
     * CLEARS `proxyMode` on its way out (the Psiphon branch does, at the comment
     * about a session leaving the flag matching reality). A caller that tears the
     * dead session down first and asks afterwards would therefore be told "VPN
     * mode" about a session that was proxy-only, and seal a device that never had
     * a TUN. Every drop-path caller reads the flag BEFORE its teardown and passes
     * it here — the same order the native core's `finally` already uses.
     */
    private fun sealWithKillSwitch(armed: Boolean = killSwitchArmed()): Boolean {
        if (!armed) return false
        killSwitchSealed.set(true)
        ConnectionLog.record("Kill switch active; blocking all traffic")
        rebuildKillSwitchVpn()
        return true
    }

    /**
     * Post the current notification content once.
     *
     * Every caller is a real state change (connected, protocol resolved, country
     * learned) — never a timer. See [updateTrafficNotification] for why nothing
     * periodic is allowed to call this.
     */
    /**
     * True while this service is (or claims to be) a foreground service. Every
     * notification repost is gated on it: after stopForeground+stopSelf the
     * process is still alive (the Activity keeps running), so a LATE async
     * event calling notify() would resurrect a zombie row with no service
     * behind it — the "notification stuck after disconnect" defect.
     */
    @Volatile
    private var foregroundPosted = false

    private fun repostNotification() {
        if (!foregroundPosted) return
        if (lastStatus == STATUS_DISCONNECTED) {
            foregroundPosted = false
            runCatching {
                getSystemService(NotificationManager::class.java)?.cancel(NOTIFICATION_ID)
            }
            return
        }
        try {
            getSystemService(NotificationManager::class.java)
                .notify(NOTIFICATION_ID, notification())
        } catch (_: Exception) {
        }
    }

    // The status the row must reflect. sendStatus is the single funnel through
    // which every state change passes, so these two fields keep the
    // notification builder honest about CONNECTING vs CONNECTED vs FAILED —
    // previously the builder could only ever say "VPN connected", which is why
    // a failed connect left the row frozen on "Connecting…".
    @Volatile
    private var lastStatus: String = ""

    @Volatile
    private var lastDetail: String? = null

    protected fun sendStatus(status: String, detail: String? = null, progress: Int = -1) {
        // A late "connected" after the user asked to stop (an engine's internal
        // quick-reconnect, an old controller unwinding) must never resurrect
        // the notification or the UI — it is exactly the zombie that made a
        // disconnected session look alive in the background. Legitimate
        // reconnects clear stopRequested at startTunnel() entry, so they are
        // unaffected.
        if (status == STATUS_CONNECTED && (stopRequested.get() || userInitiatedStop.get())) {
            ConnectionLog.record("Suppressed a late CONNECTED after a stop request")
            return
        }
        Log.i(LOG_TAG, "status=$status${detail?.let { " detail=$it" } ?: ""}")
        lastStatus = status
        if (detail != null) lastDetail = detail
        // Stamp the connect moment here rather than at each call site: there are
        // several paths to CONNECTED (native tunnel ready, Psiphon proxy ready,
        // tun2socks up, reconnect) and every one funnels through sendStatus.
        when (status) {
            STATUS_CONNECTED -> {
                sessionEstablished.set(true)
                if (connectedSince == 0L) connectedSince = SystemClock.elapsedRealtime()
                // The quick reconnect is over the moment a session reports connected.
                // This is the latch's normal end: the scheduled restart cannot clear
                // it itself without racing the old session's teardown readers.
                reconnectRequested.set(false)
            }
            STATUS_DISCONNECTED, STATUS_FAILED -> connectedSince = 0L
        }
        // Keep the last known figure across the many CONNECTING broadcasts that
        // carry no progress of their own, so a "Starting Tor…" message arriving
        // after "40%" does not visibly reset the percentage to nothing.
        if (progress >= 0) connectProgress = progress
        if (status == STATUS_CONNECTED || status == STATUS_DISCONNECTED || status == STATUS_FAILED) {
            connectProgress = -1
        }
        sendBroadcast(Intent(ACTION_STATUS)
            .setPackage(packageName)
            .putExtra(EXTRA_STATUS, status)
            .putExtra(EXTRA_PROGRESS, connectProgress)
            .apply { detail?.let { putExtra(EXTRA_DETAIL, it) } })
        // Mirror the transition into the foreground row. Without this, any
        // failure branch that keeps the service alive (kill-switch seal, a
        // pending reconnect, a pause) left the row frozen on the last text —
        // the "stuck on Connecting…" defect.
        repostNotification()
        TileService.requestListeningState(
            this,
            ComponentName(this, GuardTileService::class.java),
        )
    }

    /**
     * Republish the current CONNECTING state with a new percentage.
     *
     * Used by the Tor bootstrap poller, which has a number but nothing new to
     * say in words. The detail text is left untouched by passing null, so the
     * line the user is reading ("trying Meek…") survives the update.
     */
    private fun publishProgress(percent: Int) {
        if (percent == connectProgress) return
        sendStatus(STATUS_CONNECTING, null, percent)
    }

    /**
     * Mirror Tor's own bootstrap percentage into the UI while it climbs.
     *
     * Tor reports 15 bootstrap notices per attempt and [TorManager] already
     * parses them into [TorManager.progress]; polling that field is cheaper than
     * threading a callback through the process reader, and one wakeup a second
     * on a screen the user is actively watching is not a battery concern — the
     * poller is cancelled the moment the connect resolves either way.
     */
    private fun startTorProgressPolling() {
        torProgressTask?.cancel(false)
        torProgressTask = try {
            ladderScheduler.scheduleAtFixedRate({
                try {
                    if (stopRequested.get()) return@scheduleAtFixedRate
                    val percent = TorManager.progress
                    if (percent in 1..99) publishProgress(percent)
                } catch (_: Exception) {
                }
            }, 1L, 1L, TimeUnit.SECONDS)
        } catch (e: Exception) {
            Log.w(LOG_TAG, "Failed to schedule tor progress polling: ${e.message}")
            null
        }
    }

    private fun stopTorProgressPolling() {
        torProgressTask?.cancel(false)
        torProgressTask = null
    }

    private fun updateTrafficNotification(tx: Long, rx: Long) {
        val now = SystemClock.elapsedRealtime()
        // Throttle FIRST, before the rebase guard below.
        //
        // The order used to be the other way round, and that was the monthly-total
        // inflation bug. The guard zeroes `accountedTx/Rx`; the throttle then
        // returned without recording anything. So any backwards sample that landed
        // inside the 900 ms window left the accounting baseline at zero, and the
        // next sample re-added the session's entire cumulative byte count to the
        // month. One dip every 30 s over an hour of browsing turned 0.17 GB of real
        // traffic into 10.4 GB — a 60x overstatement, which is what produced the
        // reported 230 GB month.
        //
        // Returning before touching any state is the fix: a throttled callback must
        // be a pure no-op. Backwards samples are still caught, just on a callback
        // that goes on to consume them.
        if (now - lastTrafficSampleMs < 900) return

        // The core's counters are per-tunnel locals, and the core reconnects on
        // its own (the MASQUE and WireGuard reconnect loops both re-enter
        // `tun::bridge`) without the service being told. When that happens the
        // numbers arriving here go backwards, and every derived figure below —
        // the speed delta and the monthly delta — would compute a large negative
        // or absurd value from a mismatched baseline. Rebase instead of trying to
        // subtract across the discontinuity.
        if (tx < prevTx || rx < prevRx || tx < accountedTx || rx < accountedRx) {
            prevTx = 0
            prevRx = 0
            accountedTx = 0
            accountedRx = 0
            prevSpeedSampleMs = 0
            currentSpeedTx = 0
            currentSpeedRx = 0
        }

        val elapsed = now - prevSpeedSampleMs
        if (elapsed > 0 && prevSpeedSampleMs > 0) {
            currentSpeedTx = ((tx - prevTx) * 1000) / elapsed
            currentSpeedRx = ((rx - prevRx) * 1000) / elapsed
        }
        prevTx = tx
        prevRx = rx
        prevSpeedSampleMs = now

        val (monthTx, monthRx) = recordMonthlyTraffic(
            (tx - accountedTx).coerceAtLeast(0),
            (rx - accountedRx).coerceAtLeast(0),
        )
        accountedTx = tx
        accountedRx = rx
        // A plain tunnel that has moved real bytes is evidence about this carrier
        // that the chain can reuse later. Cheap: a single boolean check on the
        // common path.
        recordWorkingPlainTransport(rx)
        sendTraffic(tx, rx, monthTx, monthRx)

        if (now - lastTrafficFlushMs >= TRAFFIC_FLUSH_MS) {
            flushMonthlyTraffic()
            lastTrafficFlushMs = now
        }

        // The notification is NOT reposted here any more.
        //
        // It used to be, every 5 seconds, because it carried live byte counters
        // and speeds. That was the lock-screen alarm the user reported: the row
        // is IMPORTANCE_DEFAULT (required, or MIUI's lock screen drops it as
        // "silent"), and on MIUI every *post* of a DEFAULT row pokes the ambient
        // display even with setOnlyAlertOnce and no sound or vibration on the
        // channel. A tunnel left connected overnight therefore woke the screen
        // 720 times an hour.
        //
        // With the counters gone from the text there is nothing left in it that
        // changes second to second: the elapsed time is drawn by SystemUI's own
        // chronometer (see [notification]), and protocol and country only change
        // when something real happens — each of which reposts once, from its own
        // call site. So the steady state is exactly zero posts.
        lastTrafficSampleMs = now
    }

    /**
     * Adds this sample to the monthly totals, in memory.
     *
     * The disk write is deliberately not here — see [flushMonthlyTraffic] and the
     * fields it persists. The date is also only formatted when the month is not
     * already known, because building a SimpleDateFormat once a second to
     * re-derive the same string is waste in its own right.
     */
    private fun recordMonthlyTraffic(tx: Long, rx: Long): Pair<Long, Long> {
        // First sample of this process, or the month rolled over mid-session.
        loadMonthlyTotals()
        monthTxTotal += tx
        monthRxTotal += rx
        return monthTxTotal to monthRxTotal
    }

    private fun currentMonthKey(): String =
        java.text.SimpleDateFormat("yyyy-MM", java.util.Locale.US).format(java.util.Date())

    /** Loads the persisted monthly totals into memory, once per month key. */
    private fun loadMonthlyTotals() {
        val month = currentMonthKey()
        if (monthKey == month) return
        // The month just rolled over mid-session: persist what the old month
        // accumulated before its key is replaced. Without this, everything since
        // the last 60-second flush was silently dropped from the month that ended,
        // because `monthKey` is what flushMonthlyTraffic() writes under.
        if (monthKey != null) flushMonthlyTraffic()
        val prefs = getSharedPreferences(TRAFFIC_PREFS, MODE_PRIVATE)
        // Discard totals written by a build that had the inflation bug.
        //
        // Fixing the accounting does not fix the number already on disk: it was
        // overstated by roughly the number of throttled backwards samples, which
        // varies per device, so there is no honest factor to divide by. Zeroing
        // once is the only truthful option — the month restarts from a correct
        // baseline instead of carrying a figure nobody can interpret.
        //
        // Gated on a stored schema version, not on the app version, so it happens
        // exactly once ever rather than on every update from here on.
        if (prefs.getInt(TRAFFIC_SCHEMA, 0) < TRAFFIC_SCHEMA_VERSION) {
            // Was there actually anything to throw away? On a fresh install there
            // is not, and announcing "your total was miscounted" to someone who
            // has never had a total is both false and alarming — the line showed
            // up on the first line of every field log for that reason.
            val hadTotals = prefs.contains(TRAFFIC_TX) || prefs.contains(TRAFFIC_RX)
            prefs.edit()
                .putInt(TRAFFIC_SCHEMA, TRAFFIC_SCHEMA_VERSION)
                .remove(TRAFFIC_MONTH)
                .remove(TRAFFIC_TX)
                .remove(TRAFFIC_RX)
                // commit(), not apply(): this must be on disk before anything
                // else, because if the write is lost the discard runs again on the
                // next launch and the month restarts from zero a second time.
                .commit()
            monthTxTotal = 0
            monthRxTotal = 0
            monthKey = month
            if (hadTotals) {
                ConnectionLog.record("Monthly traffic counter reset — previous total was miscounted")
            }
            return
        }
        val stored = prefs.getString(TRAFFIC_MONTH, null)
        monthTxTotal = if (stored == month) prefs.getLong(TRAFFIC_TX, 0) else 0
        monthRxTotal = if (stored == month) prefs.getLong(TRAFFIC_RX, 0) else 0
        monthKey = month
    }

    /**
     * Clears everything that describes the *current session's* traffic.
     *
     * Called at the start of every tunnel. The core's counters are locals inside
     * `tun::bridge`, so each new tunnel restarts them at zero; every mirror of
     * them here has to restart too.
     *
     * This is what the connect/disconnect/connect failure came down to. The
     * activity's verification gate takes `rxAtStart = trafficRx` when the
     * transport reports CONNECTED and then waits for `trafficRx` to reach
     * `rxAtStart + VERIFY_MIN_RX_BYTES`. `trafficRx` is fed straight from
     * `currentRx` here, and neither was ever reset, so on the second connect of
     * a process the gate demanded that a counter starting from zero exceed the
     * *previous* session's final total. It never could, so verification always
     * timed out after 18s and the UI reported "handshake succeeded but nothing
     * passes" for a tunnel that was working. Force-stopping the app made the
     * first connect succeed again because fresh fields start at zero — which is
     * exactly the workaround that was being used.
     *
     * The monthly totals are deliberately NOT cleared: they are cumulative
     * across sessions. Only the per-session deltas reset, and `accountedTx/Rx`
     * going to zero is what keeps the monthly accounting correct — the next
     * sample's delta is measured from zero, matching the core's fresh counter.
     */
    private fun resetSessionTraffic() {
        // The month totals are read lazily on the first sample; make sure they are
        // loaded before broadcasting, or a reset before any traffic would tell the
        // UI the month total is zero and the traffic screen would blank out.
        loadMonthlyTotals()
        currentTx = 0
        currentRx = 0
        prevTx = 0
        prevRx = 0
        currentSpeedTx = 0
        currentSpeedRx = 0
        accountedTx = 0
        accountedRx = 0
        // Zeroed, not set to `now`: these are throttle stamps, and a fresh
        // session should publish its first sample immediately rather than wait
        // out a window inherited from the tunnel that just died.
        prevSpeedSampleMs = 0
        lastTrafficSampleMs = 0
        psiphonUdpFilteredLogged = false
        // Per-session latch: each tunnel gets one chance to prove its transport
        // works. Without this reset the flag would stay set for the life of the
        // process, so a later session on a different transport (or a different
        // network) would never record what actually worked.
        plainTransportRecorded = false
        // The UI keeps its own mirrors, and it cannot know the core restarted
        // counting unless it is told. Without this broadcast the activity would
        // hold the old totals until the first traffic sample of the new session,
        // and the verification baseline is taken before that arrives.
        sendTraffic(0, 0, monthTxTotal, monthRxTotal)
    }

    /**
     * Writes the in-memory monthly totals to disk.
     *
     * Called on a slow timer from the traffic path and unconditionally on
     * teardown, so an ordinary disconnect always persists an exact figure.
     */
    private fun flushMonthlyTraffic() {
        val month = monthKey ?: return
        getSharedPreferences(TRAFFIC_PREFS, MODE_PRIVATE).edit()
            .putString(TRAFFIC_MONTH, month)
            .putLong(TRAFFIC_TX, monthTxTotal)
            .putLong(TRAFFIC_RX, monthRxTotal)
            .apply()
    }

    private fun sendTraffic(tx: Long, rx: Long, monthTx: Long, monthRx: Long) {
        sendBroadcast(Intent(ACTION_STATUS)
            .setPackage(packageName)
            .putExtra(EXTRA_TRAFFIC_TX, tx)
            .putExtra(EXTRA_TRAFFIC_RX, rx)
            .putExtra(EXTRA_TRAFFIC_SPEED_TX, currentSpeedTx)
            .putExtra(EXTRA_TRAFFIC_SPEED_RX, currentSpeedRx)
            .putExtra(EXTRA_TRAFFIC_MONTH_TX, monthTx)
            .putExtra(EXTRA_TRAFFIC_MONTH_RX, monthRx))
    }

    /**
     * Broadcasts the core-measured exit address to the UI.
     *
     * Address only. The country is a geolocation question, which the UI answers
     * over whatever link it has — the answer for a given address is the same
     * either way, so it does not need to be asked from inside the tunnel.
     */
    private fun sendExitIp(ip: String) {
        sendBroadcast(Intent(ACTION_STATUS)
            .setPackage(packageName)
            .putExtra(EXTRA_EXIT_IP, ip))
    }

    protected open fun startAsForeground() {
        val manager = getSystemService(NotificationManager::class.java)
        ensureNotificationChannel(manager)
        val notification = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle("Connecting…")
            .setContentText(prettyProtocol())
            .setSmallIcon(R.drawable.ic_notification)
            .apply {
                appBadge()?.let { setLargeIcon(it) }
            }
            .setColor(NOTIFICATION_ACCENT)
            .setOngoing(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setOnlyAlertOnce(true)
            // No elapsed time yet, and a "0 seconds ago" stamp on a connect
            // attempt is noise.
            .setShowWhen(false)
            .build()
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.UPSIDE_DOWN_CAKE) {
            startForeground(NOTIFICATION_ID, notification, ServiceInfo.FOREGROUND_SERVICE_TYPE_SPECIAL_USE)
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
        foregroundPosted = true
    }

    /**
     * Create the notification channel so the row survives on the lock screen.
     *
     * Why the old channel did not: it was `IMPORTANCE_LOW`, which Android files as
     * a *silent* notification, and the lock screen's own filter ("Show sensitive /
     * Don't show silent notifications", plus the equivalent on MIUI/EMUI/One UI)
     * drops silent rows entirely on many devices. That is the difference the user
     * sees against other VPN apps: it is the importance class, not the content.
     *
     * So the channel is `IMPORTANCE_DEFAULT` — the alerting class, which the lock
     * screen keeps — with sound and vibration explicitly removed. Alerting without
     * noise is the combination a VPN status row wants; raising importance alone
     * would have made it beep.
     *
     * `lockscreenVisibility = PUBLIC` is the second half: with `PRIVATE` (the
     * default) a device set to hide sensitive content shows "Contents hidden"
     * instead of the status. Nothing here is sensitive — app name, protocol,
     * byte counters — and hiding it defeats the purpose of the request.
     *
     * Battery cost of all this: zero. It changes how an already-posted
     * notification is classified, not how often it is posted.
     */
    private fun ensureNotificationChannel(manager: NotificationManager) {
        // Visibility and importance are frozen at creation time, so the old
        // channel can never be upgraded in place — it is removed instead. Harmless
        // when it was never created (fresh install).
        try { manager.deleteNotificationChannel(CHANNEL_ID_LEGACY) } catch (_: Exception) {}
        val channel = NotificationChannel(
            CHANNEL_ID,
            "VPN Service",
            NotificationManager.IMPORTANCE_DEFAULT
        ).apply {
            lockscreenVisibility = Notification.VISIBILITY_PUBLIC
            setSound(null, null)
            enableVibration(false)
            enableLights(false)
            setShowBadge(false)
        }
        manager.createNotificationChannel(channel)
    }

    /**
     * The ongoing status notification.
     *
     * Takes no traffic figures: byte counters and speeds were removed from the
     * text (see [updateTrafficNotification]), which is what allows the row to be
     * posted only on real state changes instead of every few seconds.
     */
    private fun notification(): Notification {
        val intent = Intent(this, MainActivity::class.java).apply {
            flags = Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP
        }
        val pendingIntent = PendingIntent.getActivity(
            this, 0, intent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val disconnectIntent = Intent(this, this::class.java).apply {
            action = ACTION_DISCONNECT
            putExtra(EXTRA_CONFIG, storedConfig ?: "")
        }
        val disconnectPendingIntent = PendingIntent.getService(
            this, 1, disconnectIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        val reconnectIntent = Intent(this, this::class.java).apply {
            action = ACTION_RECONNECT
        }
        val reconnectPendingIntent = PendingIntent.getService(
            this, 2, reconnectIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        // Pause is the action that changes shape. While the
        // tunnel is up the button offers Pause, which tears the session down but
        // leaves the service in the foreground so this row survives; while it is
        // paused the same slot offers Reconnect, which restarts the session from
        // the config the user last connected with.
        val isPaused = paused.get()
        val pauseIntent = Intent(this, this::class.java).apply {
            action = if (isPaused) ACTION_RECONNECT else ACTION_PAUSE
        }
        val pausePendingIntent = PendingIntent.getService(
            this, 3, pauseIntent, PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT
        )

        // Second line: what is carrying the traffic and where it comes out.
        // Byte counters and speed are deliberately gone from here — see
        // [updateTrafficNotification] for why they were the cause of the
        // lock-screen wakeups, not just clutter.
        val method = prettyProtocol()
        // SHARD names no country at all, by request: its pool is public and a node's
        // advertised country is the publisher's label, not a measurement, so the two
        // letters were being read as a promise about where the exit is. The other
        // five transports keep theirs — Psiphon reports its region from the tunnel
        // itself and the WARP/Tor paths get theirs from the activity's geolocation
        // lookup, both of which describe the exit that is actually carrying traffic.
        //
        // Suppressed here rather than at the source: the active node's country is
        // still what the main screen shows, and it belongs there. This is a
        // notification-only decision.
        val country = if (currentProtocol.contains("SHARD")) {
            ""
        } else {
            currentCountry
        }
        val subtitle = if (country.isNotBlank()) "$method • $country" else method

        // State-aware row text. lastStatus/lastDetail are funnelled through
        // sendStatus, so the row now tells the truth in every branch that
        // keeps the service alive — including a failed connect, which used to
        // be indistinguishable from a working one ("Connecting…" forever).
        //
        // NOTE: `connected` is a session LATCH — startTunnel sets it true on
        // entry, long before the tunnel carries traffic. It must never gate
        // the connecting state; only lastStatus may.
        val failed = lastStatus == STATUS_FAILED
        val connectedNow = lastStatus == STATUS_CONNECTED
        val disconnected = lastStatus == STATUS_DISCONNECTED
        val connecting = !failed && !connectedNow && !disconnected &&
            (lastStatus == STATUS_CONNECTING || lastStatus == STATUS_STARTING ||
                lastStatus == STATUS_SCANNING || lastStatus.isEmpty())

        val title = when {
            disconnected -> "VPN disconnected"
            failed -> "Connection failed"
            // Pause tears the tunnel down but keeps the service: lastStatus
            // stays CONNECTED, so without this branch the row kept claiming a
            // live VPN that was actually paused.
            paused.get() -> "VPN paused"
            connecting -> if (connectProgress >= 0) "Connecting… $connectProgress%" else "Connecting…"
            proxyMode -> "SOCKS proxy on ${CoreConfig.proxyListenPort(this)}"
            connected.get() || connectedNow -> "VPN connected"
            else -> "VPN disconnected"
        }

        val contentText = when {
            disconnected -> "Tunnel disconnected"
            paused.get() -> "Tap Reconnect to resume the tunnel"
            failed -> (lastDetail ?: "Tap to open the app for details").let { if (it.length > 80) it.take(77) + "…" else it }
            connecting -> (lastDetail ?: prettyProtocol()).let { if (it.length > 80) it.take(77) + "…" else it }
            else -> subtitle
        }

        val builder = Notification.Builder(this, CHANNEL_ID)
            .setContentTitle(title)
            .setContentText(contentText)
            .setSmallIcon(R.drawable.ic_notification)
            .apply {
                appBadge()?.let { setLargeIcon(it) }
            }
            // Tints the small icon and the header text in the app's own accent,
            // which is what makes the row read as Asha Guard's at a glance.
            .setColor(NOTIFICATION_ACCENT)
            .setContentIntent(pendingIntent)
            .setOngoing(true)
            .setCategory(Notification.CATEGORY_SERVICE)
            // Same reasoning as the channel: nothing here is sensitive, and PRIVATE
            // would render "Contents hidden" on a device that hides sensitive
            // content — the exact case the user is complaining about.
            .setVisibility(Notification.VISIBILITY_PUBLIC)
            .setOnlyAlertOnce(true)
            .addAction(
                android.R.drawable.ic_media_pause,
                if (isPaused) "Reconnect" else "Pause",
                pausePendingIntent
            )
            .addAction(android.R.drawable.ic_menu_close_clear_cancel, "Disconnect", disconnectPendingIntent)

        if (!isPaused) {
            builder.addAction(android.R.drawable.ic_menu_revert, "Reconnect", reconnectPendingIntent)
        }

        // The session timer, ticked by the system rather than by us.
        //
        // This is the whole fix for the lock-screen buzzing. Putting an elapsed
        // time in the text would mean re-posting the notification every second,
        // and on MIUI/EMUI every post of an IMPORTANCE_DEFAULT row wakes the
        // ambient display even with setOnlyAlertOnce — which is exactly what the
        // user saw. setUsesChronometer hands the clock to SystemUI: it counts up
        // on its own from `when`, forever, with zero further posts from us.
        //
        // `when` is derived by mapping the elapsedRealtime stamp we already keep
        // onto wall-clock time; using System.currentTimeMillis() directly would
        // restart the displayed timer on every repost.
        if (connectedSince > 0L) {
            val elapsed = SystemClock.elapsedRealtime() - connectedSince
            builder.setWhen(System.currentTimeMillis() - elapsed)
                .setUsesChronometer(true)
                .setShowWhen(true)
        } else {
            builder.setShowWhen(false)
        }

        return builder.build()
    }

    /**
     * Human-readable transport name for the notification.
     *
     * [currentProtocol] is upper-cased raw config text ("PSIPHON-OVER-WARP",
     * "TOR", "MASQUE"), which is right for substring matching and wrong for a
     * user-facing line. For Tor it also names the transport that actually
     * carried the circuit, because "Tor" alone hides the difference between a
     * direct connection and one riding a Snowflake proxy.
     *
     * Tor over WARP has no marker in [currentProtocol] — the chain is decided from
     * the preference, not the config string — so [chainMode] is what distinguishes
     * it here.
     */
    private fun prettyProtocol(): String = when {
        currentProtocol.contains(CHAIN_PROTOCOL_MARKER) -> "Psiphon over WARP"
        currentProtocol.contains("TOR") -> {
            val mode = TorManager.activeMode?.let { " (${it.label})" } ?: ""
            if (chainMode) "Tor$mode over WARP" else "Tor$mode"
        }
        currentProtocol.contains("PSIPHON") -> "Psiphon"
        // Plain "SHARD", with no country beside it: the two letters were the
        // publisher's own label for the node rather than a measured exit, so the
        // notification now names the method only — see [notification]. The address
        // used to be printed here, but it is the Cloudflare edge every node in the
        // pool shares, so it told the user nothing while looking like it told them
        // something.
        currentProtocol.contains("AETHER") -> "Aether"
        currentProtocol.contains("LANTERN") -> "Lantern"
        currentProtocol.contains("SHARD") -> "SHARD"
        currentProtocol.contains("MASQUE") -> "MASQUE"
        currentProtocol.contains("WIREGUARD") -> "WireGuard"
        currentProtocol.contains("GOOL") -> "WARP-on-WARP"
        currentProtocol.isBlank() -> "Tunnel"
        else -> currentProtocol.lowercase().replaceFirstChar { it.uppercase() }
    }

    /**
     * The app's launcher artwork as a round, full-colour notification badge.
     *
     * Rendered here rather than handed to the system as
     * `Icon.createWithResource(R.mipmap.ic_launcher)` because that resource is an
     * adaptive icon: launchers apply a mask to it, but `setLargeIcon` does not,
     * so on several OEM shells it lands as an unmasked square with the
     * background plate showing at the corners. Compositing background+foreground
     * into a circular bitmap ourselves gives the same round badge on every
     * device.
     *
     * Cached: this is a 128 px bitmap draw, and rebuilding it on every repost
     * would be pure waste on a row that is posted for hours.
     */
    protected open fun appBadge(): android.graphics.drawable.Icon? {
        cachedBadge?.let { return it }
        return runCatching {
            val size = (resources.displayMetrics.density * 48f).toInt().coerceAtLeast(96)
            val bitmap = android.graphics.Bitmap.createBitmap(
                size, size, android.graphics.Bitmap.Config.ARGB_8888
            )
            val canvas = android.graphics.Canvas(bitmap)

            // Circular clip first, so both layers are trimmed identically.
            val clip = android.graphics.Path().apply {
                addCircle(size / 2f, size / 2f, size / 2f, android.graphics.Path.Direction.CW)
            }
            canvas.clipPath(clip)

            val d = getDrawable(R.drawable.app_icon_asha)
            d?.apply {
                setBounds(0, 0, size, size)
                draw(canvas)
            }
            android.graphics.drawable.Icon.createWithBitmap(bitmap)
                .also { cachedBadge = it }
        }.getOrNull()
    }

    private fun Builder.applyIranBypass(): Builder {
        return IranBypassHelper.applyTo(this, this@GuardVpnService)
    }

    private fun Builder.applySplitTunneling(): Builder {
        return SplitTunnelSettings(this@GuardVpnService).applyTo(this, this@GuardVpnService)
    }

    /**
     * Keep local-network destinations off the tunnel, when the user asked for it.
     *
     * [addresses] is only consulted to recognise a WARP/Zero-Trust CGNAT identity,
     * so the transports that have no such object (SHARD, Psiphon, Tor, the chain's
     * inner leg) pass null and get the ordinary range set.
     *
     * [tun] must be the address plan the caller just gave the Builder, and passing
     * it is not optional on those paths. AOSP's `excludeRoute(p)` is
     * `addRoute(p, RTN_THROW)`, and `addRoute` looks a prefix up by destination and
     * REPLACES the existing entry — the public docs say so outright. Every
     * tun2socks path routes its own subnet (`addRoute(address.subnet, …)`) and puts
     * the resolver inside it (`addDnsServer(address.router)`), and
     * [Tun2SocksManager.selectPrivateAddress] picks from 10/8, 172.16/12,
     * 192.168/16 — the same ranges being excluded here. Excluding the one it chose
     * would turn the TUN's own route into a throw route and take lwIP's resolver
     * with it: DNS dead on a tunnel that still looks connected. Hence the skip.
     *
     * Nothing is lost by skipping it, because selectPrivateAddress only returns a
     * range no live interface is using — never the user's actual LAN.
     */
    private fun Builder.applyLanAccess(
        addresses: NativeCore.TunnelAddresses? = null,
        tun: Tun2SocksManager.PrivateAddress? = null,
    ): Builder {
        if (!lanBypassEnabled()) return this
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.TIRAMISU) {
            ConnectionLog.record("LAN access uses system local routes on Android 12 and older")
            return this
        }
        val ranges = mutableListOf(
            "10.0.0.0/8",
            "192.168.0.0/16",
            "fc00::/7",
            "fe80::/10",
        )
        // Upstream v0.8.0: WARP/Zero Trust device and gateway addresses live in
        // 172.16.0.0/12. Excluding that range would leak org DNS/gateway onto the
        // LAN, so it is only bypassed when we are not on a WARP CGNAT identity.
        // A null identity cannot be one, so the range is included there.
        if (addresses == null || !isWarpCgnat(addresses)) {
            ranges.add(1, "172.16.0.0/12")
        }
        val tunCidr = tun?.let { "${it.subnet}/${it.prefixLength}" }
        val v4Addr = addresses?.let { parseTunnelAddress(it.ipv4, 32)?.first }
            ?: tun?.let { runCatching { InetAddress.getByName(it.ipAddress) }.getOrNull() }
        val v6Addr = addresses?.let { parseTunnelAddress(it.ipv6, 128)?.first }

        var skipped = false
        ranges.forEach { cidr ->
            if (cidr == tunCidr) {
                skipped = true
                return@forEach
            }
            val (address, prefix) = cidr.split('/')
            val ipPrefix = runCatching { IpPrefix(InetAddress.getByName(address), prefix.toInt()) }.getOrNull()
            if (ipPrefix == null) return@forEach
            if (v4Addr != null && ipPrefix.contains(v4Addr)) {
                ConnectionLog.record("LAN access: $cidr skipped (contains tunnel IPv4 $v4Addr)")
                skipped = true
                return@forEach
            }
            if (v6Addr != null && ipPrefix.contains(v6Addr)) {
                ConnectionLog.record("LAN access: $cidr skipped (contains tunnel IPv6 $v6Addr)")
                skipped = true
                return@forEach
            }
            runCatching {
                excludeRoute(ipPrefix)
            }.onFailure { e ->
                Log.w(LOG_TAG, "excludeRoute failed for $cidr: ${e.message}")
            }
        }
        if (skipped) {
            ConnectionLog.record("LAN access: kept routes overlapping tunnel address")
        }
        ConnectionLog.record("LAN routes bypass the VPN")
        return this
    }

    /**
     * Upstream v0.8.0 renamed the LAN preference from `lan_sharing` to
     * `lan_bypass` and migrates the old value on first read. Kept verbatim so the
     * service and the merged MainActivity agree on which key is authoritative.
     */
    private fun lanBypassEnabled(): Boolean {
        val prefs = getSharedPreferences("settings", MODE_PRIVATE)
        if (!prefs.contains(LAN_BYPASS_PREF) && prefs.getBoolean("lan_sharing", false)) {
            prefs.edit().putBoolean(LAN_BYPASS_PREF, true).apply()
            return true
        }
        return prefs.getBoolean(LAN_BYPASS_PREF, false)
    }

    private fun Builder.applyTunnelAddresses(
        addresses: NativeCore.TunnelAddresses,
        mtu: Int = 1500,
        allowIpv6: Boolean = true,
    ): Builder {
        val v4 = parseTunnelAddress(addresses.ipv4, 32)
            ?: error("Zero Trust identity has no usable IPv4 address")
        addAddress(v4.first, v4.second)
        addRoute("0.0.0.0", 0)
        if (allowIpv6) {
            val v6 = parseTunnelAddress(addresses.ipv6, 128)
            if (v6 != null && mtu >= 1280) {
                addAddress(v6.first, v6.second)
                addRoute("::", 0)
            }
        }
        return this
    }

    private fun Builder.applyGatewayProxy(
        config: String,
        addresses: NativeCore.TunnelAddresses,
    ): Builder {
        if (!JSONObject(config).optBoolean("gateway", false)) return this
        val parsed = parseSocketAddress(addresses.gatewayProxy) ?: return this
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            setHttpProxy(ProxyInfo.buildDirectProxy(parsed.first, parsed.second))
            ConnectionLog.record("Zero Trust gateway ${parsed.first}:${parsed.second}")
        } else {
            ConnectionLog.record("Gateway filtering in VPN mode needs Android 10 or newer")
        }
        return this
    }

    private fun parseTunnelAddress(raw: String, defaultPrefix: Int): Pair<InetAddress, Int>? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        val host = trimmed.substringBefore('/')
        val prefix = trimmed.substringAfter('/', missingDelimiterValue = "")
            .toIntOrNull() ?: defaultPrefix
        val address = runCatching { InetAddress.getByName(host) }.getOrNull() ?: return null
        val maxPrefix = if (address.address.size == 4) 32 else 128
        return address to prefix.coerceIn(0, maxPrefix)
    }

    private fun parseSocketAddress(raw: String): Pair<String, Int>? {
        val trimmed = raw.trim()
        if (trimmed.isEmpty()) return null
        return if (trimmed.startsWith('[')) {
            val host = trimmed.substringAfter('[').substringBefore(']')
            val port = trimmed.substringAfter("]:", "").toIntOrNull() ?: return null
            host to port
        } else {
            val separator = trimmed.lastIndexOf(':')
            if (separator <= 0) return null
            val host = trimmed.substring(0, separator)
            val port = trimmed.substring(separator + 1).toIntOrNull() ?: return null
            host to port
        }
    }

    private fun isWarpCgnat(addresses: NativeCore.TunnelAddresses): Boolean {
        val host = addresses.ipv4.substringBefore('/').trim()
        val octets = host.split('.')
        if (octets.size == 4) {
            val first = octets[0].toIntOrNull()
            val second = octets[1].toIntOrNull()
            if (first == 172 && second != null && second in 16..31) return true
        }
        return addresses.gatewayProxy.contains("172.16.") ||
            addresses.gatewayProxy.contains("172.17.") ||
            addresses.gatewayProxy.contains("172.18.")
    }

    private fun Builder.applyDns(
        config: String,
        addresses: NativeCore.TunnelAddresses,
        mtu: Int = 1500,
        allowIpv6: Boolean = true,
    ): Builder {
        // OURS, kept over upstream's version — this is load-bearing for Psiphon.
        //
        // Carrier DNS on Iranian mobile networks is both censored and rejected by
        // Psiphon's SOCKS5 (reply 5), so public resolvers are forced first and any
        // carrier-supplied server is filtered out rather than merely appended
        // after. Upstream instead uses 1.1.1.1/1.0.0.1 only as a *fallback* when
        // the config lists nothing, which would let carrier DNS through.
        val forcedDns = listOf("1.1.1.1", "8.8.8.8")
        forcedDns.forEach { addDnsServer(InetAddress.getByName(it)) }

        // Only advertise a v6 resolver when IPv6 is actually allowed on the TUN;
        // advertising 2606:4700:4700::1111 while dropping IPv6 blackholes DNS.
        if (allowIpv6 && addresses.ipv6.isNotBlank() && mtu >= 1280) {
            runCatching { addDnsServer(InetAddress.getByName("2606:4700:4700::1111")) }
        }

        // Also add any DNS servers from config (for non-Psiphon protocols),
        // running MSN-GUARD v3.5's bounded 900ms health check so unresponsive
        // custom resolvers are demoted behind public fallbacks instead of stalling Android.
        val configured = JSONObject(config).optString("dns_servers")
        val customAddrs = configured.split(',', ';', ' ', '\n')
            .map(String::trim)
            .filter(String::isNotEmpty)
            .filterNot { token ->
                val l = token.lowercase()
                l.startsWith("tls://") || l.startsWith("dot://") ||
                    l.startsWith("https://") || l.startsWith("doh:")
            }
            .mapNotNull { entry ->
                val address = when {
                    entry.startsWith('[') -> entry.substringAfter('[').substringBefore(']')
                    entry.count { it == ':' } == 1 -> entry.substringBefore(':')
                    else -> entry
                }
                runCatching { InetAddress.getByName(address) }.getOrNull()
            }
            .distinct()
            .filter { it.hostAddress?.let { addr -> addr !in forcedDns } ?: false }

        if (customAddrs.isNotEmpty()) {
            val assessment = TunnelDnsHealth.assess(customAddrs)
            ConnectionLog.record("DNS health: ${assessment.describe()}")
            val deadSet = if (assessment.fallbackAlive) assessment.dead.toSet() else emptySet()
            val alive = customAddrs.filter { (it.hostAddress ?: it.toString()) !in deadSet }
            val demoted = customAddrs.filter { (it.hostAddress ?: it.toString()) in deadSet }
            alive.forEach { addDnsServer(it) }
            demoted.forEach { addDnsServer(it) }
        }

        ConnectionLog.record("DNS forced to public resolvers, carrier DNS excluded")
        return this
    }

    /**
     * Give a fresh install a WARP identity on a carrier that blocked
     * api.cloudflareclient.com.
     *
     * Raises SHARD — the one transport with no dependency on that API — and lets
     * the core register through xray's SOCKS listener.
     */
    private fun provisionIdentityThroughShard(protocol: String): String? {
        if (IdentityProvisioner.hasIdentity(this, protocol)) return null
        val outcome = IdentityProvisioner.probeAndRaiseShard(
            this,
            probe = !IdentityProvisioner.apiAlreadyMeasuredBlocked(this),
        )
        if (outcome.direct) return null
        val listener = outcome.listener ?: run {
            ConnectionLog.record("Identity: SHARD could not start to provision through")
            return null
        }
        provisionedShardOurselves = !IdentityProvisioner.shardWasAlreadyRunning
        ConnectionLog.record("Identity: account API blocked — provisioning through SHARD")
        return listener
    }

    /**
     * Take the SHARD session that [provisionIdentityThroughShard] raised back
     * down, once the identity it was raised for is settled.
     */
    private fun stopProvisioningShard() {
        if (!provisionedShardOurselves) return
        provisionedShardOurselves = false
        IdentityProvisioner.releaseShardListener(startedOurselves = true)
    }
}
