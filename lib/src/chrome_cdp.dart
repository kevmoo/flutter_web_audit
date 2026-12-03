import 'dart:async';
import 'dart:convert';
import 'dart:io';
import 'dart:typed_data';

import 'package:http/http.dart' as http;
import 'package:path/path.dart' as p;
import 'package:webkit_inspection_protocol/webkit_inspection_protocol.dart'
    show WipConnection, WipEvent;

final RegExp _devToolsListeningPattern = RegExp(
  r'DevTools listening on (ws://\S+)',
);

/// Thrown when a Chrome/Chromium binary cannot be located or fails to start
/// with Chrome DevTools Protocol enabled.
class ChromeLaunchException implements Exception {
  const ChromeLaunchException(this.message);

  final String message;

  @override
  String toString() => message;
}

/// Configuration for launching a headless or headed Chromium session over CDP.
class ChromeLaunchOptions {
  const ChromeLaunchOptions({
    this.width = 1440,
    this.height = 900,
    this.userDataDir,
    this.headless = true,
    this.noProxyServer = false,
    this.noSandbox = false,
    this.extraFlags = const <String>[],
    this.chromeBinary,
    this.envVars = const <String>['CHROME_EXECUTABLE'],
    this.startupTimeout = const Duration(seconds: 30),
  });

  final int width;
  final int height;
  final Directory? userDataDir;
  final bool headless;
  final bool noProxyServer;
  final bool noSandbox;
  final List<String> extraFlags;
  final String? chromeBinary;
  final List<String> envVars;
  final Duration startupTimeout;
}

/// One network request observed over Chrome DevTools Protocol.
class CdpNetworkRecord {
  CdpNetworkRecord({
    required this.requestId,
    required this.url,
    required this.method,
  });

  final String requestId;
  final String url;
  final String method;
  int? status;
  String? mimeType;
  String? cacheControl;
  String? serverHeader;
  int encodedDataLength = 0;
  bool fromDiskCache = false;
  bool fromServiceWorker = false;
  bool fromMemoryCache = false;
  String? failure;

  String get path => Uri.tryParse(url)?.path ?? url;

  bool get isFromCache => fromDiskCache || fromMemoryCache || fromServiceWorker;

  /// Short label describing where the response bytes came from.
  String get source {
    if (failure != null) return 'FAILED(${failure!})';
    if (fromServiceWorker) return 'service-worker';
    if (fromMemoryCache) return 'memory-cache';
    if (fromDiskCache) return 'disk-cache';
    if (status == 304) return 'revalidated-304';
    return 'network';
  }

  Map<String, Object?> toJson() => <String, Object?>{
    'url': url,
    'method': method,
    'status': status,
    'source': source,
    'cacheControl': cacheControl,
    'mimeType': mimeType,
    if (encodedDataLength > 0) 'encodedDataLength': encodedDataLength,
  };
}

/// A service worker version reported by `ServiceWorker.workerVersionUpdated`.
class CdpServiceWorkerVersion {
  const CdpServiceWorkerVersion({
    required this.versionId,
    required this.scriptUrl,
    required this.status,
    required this.runningStatus,
  });

  final String versionId;
  final String scriptUrl;
  final String status;
  final String runningStatus;

  Map<String, Object?> toJson() => <String, Object?>{
    'versionId': versionId,
    'scriptUrl': scriptUrl,
    'status': status,
    'runningStatus': runningStatus,
  };
}

/// A script or WebAssembly module parsed by V8 (`Debugger.scriptParsed`).
class CdpParsedScript {
  const CdpParsedScript({
    required this.scriptId,
    required this.url,
    this.sourceMapUrl,
    this.scriptLanguage,
  });

  final String scriptId;
  final String url;
  final String? sourceMapUrl;
  final String? scriptLanguage;

  String get path => Uri.tryParse(url)?.path ?? url;

  Map<String, Object?> toJson() => <String, Object?>{
    'scriptId': scriptId,
    'url': url,
    if (sourceMapUrl != null && sourceMapUrl!.isNotEmpty)
      'sourceMapUrl': sourceMapUrl,
    if (scriptLanguage != null) 'scriptLanguage': scriptLanguage,
  };
}

/// Resolves a usable Chrome/Chromium binary in deterministic priority order:
/// [explicitPath], [envVars], Puppeteer Chrome for Testing caches, Playwright
/// Chromium caches, and standard macOS/Linux system installations.
String resolveChromeBinary({
  String? explicitPath,
  List<String> envVars = const <String>['CHROME_EXECUTABLE'],
  Map<String, String>? environment,
  bool Function(String path)? fileExists,
  List<String> Function(String directory)? listSubdirectories,
}) {
  final exists = fileExists ?? _defaultFileExists;
  final listDirs = listSubdirectories ?? _defaultListSubdirectories;
  final env = environment ?? Platform.environment;

  final explicit = explicitPath?.trim();
  if (explicit != null && explicit.isNotEmpty) {
    if (exists(explicit)) return explicit;
    throw ChromeLaunchException(
      'Configured Chrome binary does not exist: $explicit',
    );
  }

  final envMatch = _findFromEnv(envVars, env, exists);
  if (envMatch != null) return envMatch;

  final cacheMatch = _findInBrowserCaches(env['HOME'] ?? '', exists, listDirs);
  if (cacheMatch != null) return cacheMatch;

  final systemMatch = _findFirstExisting(_systemChromeCandidates, exists);
  if (systemMatch != null) return systemMatch;

  final envHint = envVars.isEmpty ? 'CHROME_EXECUTABLE' : envVars.join(' or ');
  throw ChromeLaunchException(
    'No Chrome/Chromium binary found. Pass --chrome-binary or set $envHint.',
  );
}

const List<String> _systemChromeCandidates = <String>[
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/Applications/Chromium.app/Contents/MacOS/Chromium',
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
];

bool _defaultFileExists(String path) => File(path).existsSync();

List<String> _defaultListSubdirectories(String directoryPath) {
  final dir = Directory(directoryPath);
  if (!dir.existsSync()) return const <String>[];
  return dir
      .listSync()
      .whereType<Directory>()
      .map((Directory d) => d.path)
      .toList();
}

String? _findFromEnv(
  List<String> envVars,
  Map<String, String> env,
  bool Function(String path) exists,
) {
  for (final name in envVars) {
    final value = env[name]?.trim();
    if (value != null && value.isNotEmpty && exists(value)) {
      return value;
    }
  }
  return null;
}

String? _findInBrowserCaches(
  String home,
  bool Function(String path) exists,
  List<String> Function(String directory) listDirs,
) {
  final cacheSpecs = <_CacheSearchSpec>[
    if (home.isNotEmpty)
      _CacheSearchSpec(
        root: p.join(home, '.cache', 'puppeteer', 'chrome'),
        prefix: 'linux-',
        relativeBinaries: const <String>['chrome-linux64/chrome'],
      ),
    const _CacheSearchSpec(
      root: '/tmp/puppeteer_chrome/chrome',
      prefix: 'linux-',
      relativeBinaries: <String>['chrome-linux64/chrome'],
    ),
    if (home.isNotEmpty)
      _CacheSearchSpec(
        root: p.join(home, '.cache', 'ms-playwright'),
        prefix: 'chromium-',
        relativeBinaries: const <String>[
          'chrome-linux/chrome',
          'chrome-linux64/chrome',
        ],
      ),
  ];

  for (final spec in cacheSpecs) {
    final match = _findNewestCacheBinary(spec, exists, listDirs);
    if (match != null) return match;
  }
  return null;
}

String? _findNewestCacheBinary(
  _CacheSearchSpec spec,
  bool Function(String path) exists,
  List<String> Function(String directory) listDirs,
) {
  final candidates =
      listDirs(spec.root)
          .where((String dir) => p.basename(dir).startsWith(spec.prefix))
          .toList()
        ..sort((String a, String b) => b.compareTo(a));

  for (final dir in candidates) {
    final match = _findFirstExisting(
      spec.relativeBinaries.map((String rel) => p.join(dir, rel)),
      exists,
    );
    if (match != null) return match;
  }
  return null;
}

String? _findFirstExisting(
  Iterable<String> candidates,
  bool Function(String path) exists,
) {
  for (final candidate in candidates) {
    if (exists(candidate)) return candidate;
  }
  return null;
}

class _CacheSearchSpec {
  const _CacheSearchSpec({
    required this.root,
    required this.prefix,
    required this.relativeBinaries,
  });

  final String root;
  final String prefix;
  final List<String> relativeBinaries;
}

/// Builds the Chromium launch arguments from [options].
///
/// Never includes `--disable-dev-shm-usage` or `--remote-allow-origins=*`.
List<String> buildChromeLaunchArgs(ChromeLaunchOptions options) => <String>[
  '--remote-debugging-port=0',
  if (options.headless) '--headless=new',
  if (options.noSandbox) '--no-sandbox',
  '--disable-extensions',
  '--disable-background-networking',
  '--disable-background-timer-throttling',
  '--disable-renderer-backgrounding',
  '--disable-sync',
  '--no-first-run',
  '--no-default-browser-check',
  if (options.noProxyServer) '--no-proxy-server',
  '--password-store=basic',
  '--use-mock-keychain',
  '--window-size=${options.width},${options.height}',
  if (options.userDataDir != null)
    '--user-data-dir=${options.userDataDir!.path}',
  ...options.extraFlags,
  'about:blank',
];

/// Builds the Chromium process environment, ensuring `GSETTINGS_BACKEND=memory`
/// on Linux while preserving all existing environment variables.
Map<String, String> buildChromeEnvironment({
  Map<String, String>? baseEnvironment,
  bool? isLinux,
}) => <String, String>{
  ...(baseEnvironment ?? Platform.environment),
  if (isLinux ?? Platform.isLinux) 'GSETTINGS_BACKEND': 'memory',
};

/// Extracts the browser WebSocket debugger URL from a Chrome stderr line.
String? parseDevToolsWsUrl(String line) =>
    _devToolsListeningPattern.firstMatch(line)?.group(1);

/// Returns true when a Chrome stderr line indicates fatal DevTools startup
/// failure that should abort launch immediately instead of waiting for timeout.
bool isDevToolsFatalStderrLine(String line) =>
    line.contains('Cannot start http server for devtools.') ||
    line.contains(
      'DevTools remote debugging requires a non-default data directory',
    );

/// Shared Chrome DevTools Protocol session for Tier 1 probing and local
/// browser verification harnesses.
class ChromeCdpSession {
  ChromeCdpSession._(
    this._process,
    this._page,
    this._browser,
    this._devtoolsPort,
    this._ownsBrowserProcess,
    this._userDataDir,
    this._targetId,
    this._stderrSubscription,
  );

  final Process _process;
  final WipConnection _page;
  final WipConnection _browser;
  final int _devtoolsPort;
  final bool _ownsBrowserProcess;
  final Directory? _userDataDir;
  final String? _targetId;
  final StreamSubscription<String>? _stderrSubscription;
  StreamSubscription<WipEvent>? _notificationSubscription;
  Future<void> Function(Uri uri)? _requestValidator;
  String? _topFrameId;
  Object? _topLevelInterceptionError;
  final List<String> blockedRequestUrls = <String>[];
  bool _closed = false;
  bool _accessibilityEnabled = false;

  /// The active page target CDP WebSocket connection.
  WipConnection get connection => _page;

  /// The browser-level CDP WebSocket connection.
  WipConnection get browserConnection => _browser;

  /// Ephemeral localhost port Chrome bound for DevTools.
  int get devtoolsPort => _devtoolsPort;

  /// Profile directory if launched with an explicit `--user-data-dir`.
  Directory? get userDataDir => _userDataDir;

  /// First validation error raised while intercepting a top-level document
  /// navigation via [enableRequestInterception].
  Object? get topLevelInterceptionError => _topLevelInterceptionError;

  final List<CdpNetworkRecord> requests = <CdpNetworkRecord>[];
  final Map<String, CdpNetworkRecord> _byId = <String, CdpNetworkRecord>{};
  final List<String> consoleErrors = <String>[];
  final List<String> consoleMessages = <String>[];
  final List<String> logEntries = <String>[];
  final Map<String, CdpServiceWorkerVersion> serviceWorkersById =
      <String, CdpServiceWorkerVersion>{};
  final List<String> serviceWorkerEvents = <String>[];
  final List<CdpParsedScript> parsedScripts = <CdpParsedScript>[];

  /// Top-level frame navigations recorded since the last [resetObservations].
  int navigations = 0;

  /// Active and observed service worker versions.
  List<CdpServiceWorkerVersion> get serviceWorkers =>
      List<CdpServiceWorkerVersion>.unmodifiable(serviceWorkersById.values);

  /// Launches Chrome with [options] and connects over CDP.
  static Future<ChromeCdpSession> launch({
    ChromeLaunchOptions options = const ChromeLaunchOptions(),
  }) async {
    options.userDataDir?.createSync(recursive: true);
    final binary = resolveChromeBinary(
      explicitPath: options.chromeBinary,
      envVars: options.envVars,
    );
    final effectiveOptions = _applyLinuxCiSandboxFallback(options);
    final args = buildChromeLaunchArgs(effectiveOptions);
    final env = buildChromeEnvironment();
    final process = await Process.start(binary, args, environment: env);
    unawaited(process.stdout.drain<void>());

    StreamSubscription<String>? stderrSub;
    try {
      final startup = await _waitForDevToolsWsUrl(
        process,
        options.startupTimeout,
      );
      stderrSub = startup.stderrSubscription;
      final browserUri = Uri.parse(startup.wsUrl);
      final port = browserUri.port;
      final pageWsUrl = await _resolveInitialPageWsUrl(
        port,
        options.startupTimeout,
      );
      final pageConn = await WipConnection.connect(pageWsUrl);
      final browserConn = await WipConnection.connect(startup.wsUrl);
      final session = ChromeCdpSession._(
        process,
        pageConn,
        browserConn,
        port,
        true,
        options.userDataDir,
        null,
        stderrSub,
      );
      await session._enableDomains();
      return session;
    } catch (_) {
      await stderrSub?.cancel();
      await _terminateProcess(process);
      rethrow;
    }
  }

  static Future<_DevToolsStartup> _waitForDevToolsWsUrl(
    Process process,
    Duration timeout,
  ) async {
    final completer = Completer<String>();
    final recentStderr = <String>[];
    final stderrSub = process.stderr
        .transform(utf8.decoder)
        .transform(const LineSplitter())
        .listen(
          (String line) =>
              _handleStartupStderrLine(line, recentStderr, completer),
          onError: (Object error, StackTrace stackTrace) {
            if (!completer.isCompleted) {
              completer.completeError(
                ChromeLaunchException('Chrome stderr error: $error'),
                stackTrace,
              );
            }
          },
        );

    unawaited(
      process.exitCode.then((int code) {
        if (!completer.isCompleted) {
          completer.completeError(
            ChromeLaunchException(
              'Chrome exited early (code $code) before DevTools started.'
              '${_formatRecentStderr(recentStderr)}',
            ),
          );
        }
      }),
    );

    try {
      final wsUrl = await completer.future.timeout(
        timeout,
        onTimeout: () => throw ChromeLaunchException(
          'Timed out after ${timeout.inSeconds}s waiting for Chrome DevTools.'
          '${_formatRecentStderr(recentStderr)}',
        ),
      );
      return _DevToolsStartup(wsUrl: wsUrl, stderrSubscription: stderrSub);
    } catch (_) {
      await stderrSub.cancel();
      rethrow;
    }
  }

  static void _handleStartupStderrLine(
    String line,
    List<String> recentStderr,
    Completer<String> completer,
  ) {
    if (recentStderr.length >= 20) {
      recentStderr.removeAt(0);
    }
    recentStderr.add(line);
    if (completer.isCompleted) return;

    final wsUrl = parseDevToolsWsUrl(line);
    if (wsUrl != null) {
      completer.complete(wsUrl);
      return;
    }
    if (isDevToolsFatalStderrLine(line)) {
      completer.completeError(
        ChromeLaunchException('Chrome DevTools startup failed: $line'),
      );
    }
  }

  static String _formatRecentStderr(List<String> lines) {
    if (lines.isEmpty) return '';
    return '\nRecent Chrome stderr:\n${lines.join('\n')}';
  }

  static Future<String> _resolveInitialPageWsUrl(
    int port,
    Duration timeout,
  ) async {
    final deadline = DateTime.now().add(timeout);
    while (DateTime.now().isBefore(deadline)) {
      final targets = await _listTargets(port);
      for (final target in targets) {
        final wsUrl = target['webSocketDebuggerUrl'] as String?;
        if (target['type'] == 'page' && wsUrl != null) {
          return wsUrl;
        }
      }
      await Future<void>.delayed(const Duration(milliseconds: 50));
    }
    throw ChromeLaunchException(
      'Chrome started on port $port but exposed no debuggable page target.',
    );
  }

  static Future<List<Map<String, Object?>>> _listTargets(int port) async {
    final resp = await http
        .get(Uri.parse('http://127.0.0.1:$port/json'))
        .timeout(const Duration(seconds: 5));
    if (resp.statusCode != 200) {
      throw ChromeLaunchException(
        'Failed to query Chrome DevTools targets (HTTP ${resp.statusCode}).',
      );
    }
    return (json.decode(resp.body) as List<Object?>)
        .cast<Map<String, Object?>>();
  }

  Future<void> _enableDomains() async {
    _notificationSubscription = _page.onNotification.listen(_onNotification);
    await _page.sendCommand('Network.enable');
    await _page.sendCommand('Page.enable');
    await _page.sendCommand('Runtime.enable');
    await _page.sendCommand('Log.enable');
    await _page.sendCommand('ServiceWorker.enable');
    await _page.sendCommand('Debugger.enable');
    await _page.sendCommand('Performance.enable');
  }

  void _onNotification(WipEvent event) {
    final params = event.params ?? const <String, Object?>{};
    switch (event.method) {
      case 'Network.requestWillBeSent':
        _onRequestWillBeSent(params);
      case 'Network.responseReceived':
        _onResponseReceived(params);
      case 'Network.loadingFinished':
        _onLoadingFinished(params);
      case 'Network.requestServedFromCache':
        _byId[params['requestId'] as String]?.fromMemoryCache = true;
      case 'Network.loadingFailed':
        _onLoadingFailed(params);
      case 'Runtime.consoleAPICalled':
        _onConsoleApiCalled(params);
      case 'Runtime.exceptionThrown':
        _onExceptionThrown(params);
      case 'Log.entryAdded':
        _onLogEntryAdded(params);
      case 'ServiceWorker.workerVersionUpdated':
        _onWorkerVersionUpdated(params);
      case 'ServiceWorker.workerErrorReported':
        _onWorkerErrorReported(params);
      case 'Debugger.scriptParsed':
        _onScriptParsed(params);
      case 'Page.frameNavigated':
        _onFrameNavigated(params);
      case 'Fetch.requestPaused':
        unawaited(_onFetchRequestPaused(params));
    }
  }

  void _onRequestWillBeSent(Map<String, Object?> params) {
    final id = params['requestId'] as String;
    final request = params['request'] as Map<String, Object?>;
    final rec = CdpNetworkRecord(
      requestId: id,
      url: request['url'] as String,
      method: request['method'] as String,
    );
    _byId[id] = rec;
    requests.add(rec);
  }

  void _onResponseReceived(Map<String, Object?> params) {
    final rec = _byId[params['requestId'] as String];
    if (rec == null) return;
    final response = params['response'] as Map<String, Object?>;
    rec
      ..status = response['status'] as int?
      ..mimeType = response['mimeType'] as String?
      ..fromDiskCache = response['fromDiskCache'] == true
      ..fromServiceWorker = response['fromServiceWorker'] == true;
    final headers = (response['headers'] as Map<String, Object?>?) ?? const {};
    rec
      ..cacheControl = _extractHeaderValue(headers, 'cache-control')
      ..serverHeader = _extractHeaderValue(headers, 'server');
  }

  static String? _extractHeaderValue(
    Map<String, Object?> headers,
    String lowerName,
  ) {
    for (final entry in headers.entries) {
      if (entry.key.toLowerCase() == lowerName) {
        return entry.value?.toString();
      }
    }
    return null;
  }

  void _onLoadingFinished(Map<String, Object?> params) {
    final rec = _byId[params['requestId'] as String];
    if (rec == null) return;
    final encoded = params['encodedDataLength'] as num?;
    if (encoded != null) {
      rec.encodedDataLength = encoded.round();
    }
  }

  void _onLoadingFailed(Map<String, Object?> params) {
    final rec = _byId[params['requestId'] as String];
    final errorText = params['errorText'] as String?;
    if (rec != null && errorText != 'net::ERR_ABORTED') {
      rec.failure = errorText;
    }
  }

  void _onConsoleApiCalled(Map<String, Object?> params) {
    final type = params['type'] as String;
    final rawArgs = (params['args'] as List<Object?>?) ?? const <Object?>[];
    final text = rawArgs
        .cast<Map<String, Object?>>()
        .map(
          (Map<String, Object?> arg) =>
              arg['value']?.toString() ?? arg['description']?.toString() ?? '',
        )
        .join(' ');
    consoleMessages.add('[$type] $text');
    if (type == 'error') {
      consoleErrors.add(text);
    }
  }

  void _onExceptionThrown(Map<String, Object?> params) {
    final details = params['exceptionDetails'] as Map<String, Object?>;
    final exception = details['exception'] as Map<String, Object?>?;
    consoleErrors.add(
      'uncaught: ${exception?['description'] ?? details['text']}',
    );
  }

  void _onLogEntryAdded(Map<String, Object?> params) {
    final entry = params['entry'] as Map<String, Object?>;
    final line =
        '${entry['level']} ${entry['source']}: ${entry['text']} '
        '${entry['url'] ?? ''}';
    logEntries.add(line);
    if (entry['level'] == 'error') {
      consoleErrors.add(line);
    }
  }

  void _onWorkerVersionUpdated(Map<String, Object?> params) {
    final versions = (params['versions'] as List<Object?>)
        .cast<Map<String, Object?>>();
    for (final v in versions) {
      final scriptUrl = v['scriptURL'] as String;
      if (!scriptUrl.startsWith('http')) continue;
      final version = CdpServiceWorkerVersion(
        versionId: v['versionId'] as String,
        scriptUrl: scriptUrl,
        status: v['status'] as String,
        runningStatus: v['runningStatus'] as String,
      );
      serviceWorkersById[version.versionId] = version;
      serviceWorkerEvents.add(
        '${version.versionId} ${version.status}/${version.runningStatus}',
      );
    }
  }

  void _onWorkerErrorReported(Map<String, Object?> params) {
    final message = params['errorMessage'];
    serviceWorkerEvents.add('ERROR $message');
    consoleErrors.add('service worker error: $message');
  }

  void _onScriptParsed(Map<String, Object?> params) {
    final url = (params['url'] as String?) ?? '';
    if (!url.startsWith('http')) return;
    final sourceMapUrl = params['sourceMapURL'] as String?;
    parsedScripts.add(
      CdpParsedScript(
        scriptId: params['scriptId'] as String,
        url: url,
        sourceMapUrl: (sourceMapUrl != null && sourceMapUrl.isNotEmpty)
            ? sourceMapUrl
            : null,
        scriptLanguage: params['scriptLanguage'] as String?,
      ),
    );
  }

  void _onFrameNavigated(Map<String, Object?> params) {
    final frame = params['frame'] as Map<String, Object?>;
    if (frame['parentId'] == null) {
      navigations++;
    }
  }

  /// Clears accumulated observations before a new navigation.
  void resetObservations() {
    requests.clear();
    _byId.clear();
    consoleErrors.clear();
    consoleMessages.clear();
    logEntries.clear();
    serviceWorkerEvents.clear();
    parsedScripts.clear();
    navigations = 0;
  }

  /// Enables CDP `Fetch` request interception to validate every browser
  /// navigation, redirect, subframe, and subresource request via [validateUri]
  /// before Chrome contacts the target host.
  Future<void> enableRequestInterception({
    required Future<void> Function(Uri uri) validateUri,
  }) async {
    _requestValidator = validateUri;
    _topLevelInterceptionError = null;
    blockedRequestUrls.clear();
    _topFrameId = await _fetchTopFrameId();
    await _page.sendCommand('Fetch.enable', <String, Object?>{
      'patterns': const <Map<String, Object?>>[
        <String, Object?>{'urlPattern': '*', 'requestStage': 'Request'},
      ],
    });
  }

  Future<String?> _fetchTopFrameId() async {
    try {
      final response = await _page.sendCommand('Page.getFrameTree');
      final tree = response.result?['frameTree'] as Map<String, Object?>?;
      final frame = tree?['frame'] as Map<String, Object?>?;
      return frame?['id'] as String?;
    } catch (_) {
      return null;
    }
  }

  Future<void> _onFetchRequestPaused(Map<String, Object?> params) async {
    final requestId = params['requestId'] as String?;
    if (requestId == null) return;
    final validator = _requestValidator;
    final request = params['request'] as Map<String, Object?>?;
    final rawUrl = request?['url'] as String? ?? '';
    if (validator == null || _isSafeInBrowserScheme(rawUrl)) {
      await _safeContinueFetchRequest(requestId);
      return;
    }

    final isTopLevel = _isTopLevelNavigationRequest(params);
    final uri = Uri.tryParse(rawUrl);
    if (uri == null) {
      await _blockFetchRequest(
        requestId,
        rawUrl,
        FormatException('Invalid URL: $rawUrl'),
        isTopLevel: isTopLevel,
      );
      return;
    }
    try {
      await validator(uri);
      await _safeContinueFetchRequest(requestId);
    } catch (error) {
      await _blockFetchRequest(
        requestId,
        rawUrl,
        error,
        isTopLevel: isTopLevel,
      );
    }
  }

  bool _isTopLevelNavigationRequest(Map<String, Object?> params) {
    final resourceType = params['resourceType'] as String?;
    if (resourceType != 'Document') return false;
    final frameId = params['frameId'] as String?;
    return _topFrameId == null || frameId == _topFrameId;
  }

  static bool _isSafeInBrowserScheme(String rawUrl) {
    final lower = rawUrl.toLowerCase();
    return lower.startsWith('about:') ||
        lower.startsWith('data:') ||
        lower.startsWith('blob:');
  }

  Future<void> _safeContinueFetchRequest(String requestId) async {
    if (_closed) return;
    try {
      await _page
          .sendCommand('Fetch.continueRequest', <String, Object?>{
            'requestId': requestId,
          })
          .timeout(const Duration(seconds: 5));
    } catch (_) {}
  }

  Future<void> _blockFetchRequest(
    String requestId,
    String rawUrl,
    Object error, {
    required bool isTopLevel,
  }) async {
    blockedRequestUrls.add(rawUrl);
    if (isTopLevel) {
      _topLevelInterceptionError ??= error;
    }
    if (_closed) return;
    try {
      await _page
          .sendCommand('Fetch.failRequest', <String, Object?>{
            'requestId': requestId,
            'errorReason': 'BlockedByClient',
          })
          .timeout(const Duration(seconds: 5));
    } catch (_) {}
  }

  static ChromeLaunchOptions _applyLinuxCiSandboxFallback(
    ChromeLaunchOptions options,
  ) {
    if (options.noSandbox || !Platform.isLinux) return options;
    final env = Platform.environment;
    final needsNoSandbox =
        env['CI'] == 'true' || env['CHROME_NO_SANDBOX'] == '1';
    if (!needsNoSandbox) return options;
    return ChromeLaunchOptions(
      width: options.width,
      height: options.height,
      userDataDir: options.userDataDir,
      headless: options.headless,
      noProxyServer: options.noProxyServer,
      noSandbox: true,
      extraFlags: options.extraFlags,
      chromeBinary: options.chromeBinary,
      envVars: options.envVars,
      startupTimeout: options.startupTimeout,
    );
  }

  /// Registers [source] to execute in every new document before page scripts.
  Future<void> addScriptToEvaluateOnNewDocument(String source) async {
    await _page.sendCommand('Page.addScriptToEvaluateOnNewDocument', {
      'source': source,
    });
  }

  /// Navigates the page target to [url].
  Future<void> navigate(Uri url) async {
    await _page.sendCommand('Page.navigate', {'url': url.toString()});
  }

  /// Reloads the current page target.
  Future<void> reload({bool ignoreCache = false}) async {
    await _page.sendCommand('Page.reload', {'ignoreCache': ignoreCache});
  }

  /// Evaluates [expression] in the active page and returns its JSON value.
  Future<Object?> evaluate(
    String expression, {
    bool awaitPromise = true,
  }) async {
    final response = await _page.sendCommand('Runtime.evaluate', {
      'expression': expression,
      'returnByValue': true,
      'awaitPromise': awaitPromise,
    });
    final res = response.result ?? const <String, Object?>{};
    final exception = res['exceptionDetails'];
    if (exception != null) {
      throw StateError('evaluate failed: $exception');
    }
    return (res['result'] as Map<String, Object?>?)?['value'];
  }

  /// Dispatches a keyboard event via `Input.dispatchKeyEvent`.
  ///
  /// When [type] is omitted, dispatches both `rawKeyDown` and `keyUp` so the
  /// caller can press a key in one call.
  Future<void> dispatchKey({
    required String key,
    String? code,
    int? windowsVirtualKeyCode,
    int modifiers = 0,
    String? type,
  }) async {
    final baseParams = <String, Object?>{
      'key': key,
      'code': ?code,
      if (windowsVirtualKeyCode != null) ...<String, Object?>{
        'windowsVirtualKeyCode': windowsVirtualKeyCode,
        'nativeVirtualKeyCode': windowsVirtualKeyCode,
      },
      if (modifiers != 0) 'modifiers': modifiers,
    };
    if (type != null) {
      await _page.sendCommand('Input.dispatchKeyEvent', <String, Object?>{
        'type': type,
        ...baseParams,
      });
      return;
    }
    await _page.sendCommand('Input.dispatchKeyEvent', <String, Object?>{
      'type': 'rawKeyDown',
      ...baseParams,
    });
    await _page.sendCommand('Input.dispatchKeyEvent', <String, Object?>{
      'type': 'keyUp',
      ...baseParams,
    });
  }

  /// Captures a screenshot of the viewport or optional [clip] region.
  Future<Uint8List> captureScreenshot({
    Map<String, Object?>? clip,
    String format = 'png',
    bool captureBeyondViewport = false,
  }) async {
    final response = await _page.sendCommand(
      'Page.captureScreenshot',
      <String, Object?>{
        'format': format,
        'clip': ?clip,
        if (captureBeyondViewport) 'captureBeyondViewport': true,
      },
    );
    final data = (response.result ?? const <String, Object?>{})['data'];
    if (data is! String || data.isEmpty) {
      throw StateError('Page.captureScreenshot returned empty image data.');
    }
    return base64.decode(data);
  }

  /// Retrieves the full CDP accessibility tree (`Accessibility.getFullAXTree`).
  Future<List<Map<String, Object?>>> getFullAXTree() async {
    if (!_accessibilityEnabled) {
      await _page.sendCommand('Accessibility.enable');
      _accessibilityEnabled = true;
    }
    final response = await _page.sendCommand('Accessibility.getFullAXTree');
    final nodes =
        (response.result ?? const <String, Object?>{})['nodes']
            as List<Object?>?;
    if (nodes == null) return const <Map<String, Object?>>[];
    return nodes.cast<Map<String, Object?>>();
  }

  /// Retrieves CDP `Performance.getMetrics` keyed by metric name.
  Future<Map<String, num>> getPerformanceMetrics() async {
    final response = await _page.sendCommand('Performance.getMetrics');
    final metrics =
        (response.result ?? const <String, Object?>{})['metrics']
            as List<Object?>?;
    final out = <String, num>{};
    if (metrics == null) return out;
    for (final raw in metrics.cast<Map<String, Object?>>()) {
      final name = raw['name'];
      final value = raw['value'];
      if (name is String && value is num) {
        out[name] = value;
      }
    }
    return out;
  }

  /// Toggles offline network emulation.
  Future<void> setOffline(bool offline) async {
    await _page.sendCommand('Network.emulateNetworkConditions', {
      'offline': offline,
      'latency': 0,
      'downloadThroughput': -1,
      'uploadThroughput': -1,
    });
  }

  /// Clears Chromium's HTTP disk cache.
  Future<void> clearBrowserCache() async {
    await _page.sendCommand('Network.clearBrowserCache');
  }

  /// Opens a second tab in the same browser process and profile, navigating to
  /// [url].
  Future<ChromeCdpSession> openTab(Uri url) async {
    final created = await _browser.sendCommand('Target.createTarget', {
      'url': 'about:blank',
    });
    final targetId = created.result!['targetId'] as String;
    final targets = await _listTargets(_devtoolsPort);
    final target = targets.firstWhere(
      (Map<String, Object?> t) => t['id'] == targetId,
      orElse: () => throw ChromeLaunchException(
        'Created target $targetId was not listed on port $_devtoolsPort.',
      ),
    );
    final pageConn = await WipConnection.connect(
      target['webSocketDebuggerUrl'] as String,
    );
    final tab = ChromeCdpSession._(
      _process,
      pageConn,
      _browser,
      _devtoolsPort,
      false,
      _userDataDir,
      targetId,
      null,
    );
    await tab._enableDomains();
    await tab.navigate(url);
    return tab;
  }

  /// Evidence snapshot suitable for structured JSON reports.
  Map<String, Object?> snapshot() => <String, Object?>{
    'requests': requests.map((CdpNetworkRecord r) => r.toJson()).toList(),
    'consoleErrors': consoleErrors,
    'logEntries': logEntries,
    'serviceWorkers': serviceWorkers
        .map((CdpServiceWorkerVersion v) => v.toJson())
        .toList(),
    'serviceWorkerEvents': serviceWorkerEvents,
    'parsedScripts': parsedScripts
        .map((CdpParsedScript s) => s.toJson())
        .toList(),
    'navigations': navigations,
  };

  /// Cleanly closes the CDP session and terminates the browser process (if
  /// owned by this session) using graceful close -> SIGTERM -> SIGKILL so no
  /// zombie Chrome processes or profile locks leak.
  Future<void> close() async {
    if (_closed) return;
    _closed = true;
    await _notificationSubscription?.cancel();
    if (!_ownsBrowserProcess) {
      await _closeOwnedTabOnly();
      return;
    }
    await _closeOwnedBrowser();
  }

  Future<void> _closeOwnedTabOnly() async {
    if (_targetId != null) {
      try {
        await _browser
            .sendCommand('Target.closeTarget', {'targetId': _targetId})
            .timeout(const Duration(seconds: 2));
      } catch (_) {}
    }
    await _safeCloseConnection(_page);
  }

  Future<void> _closeOwnedBrowser() async {
    try {
      await _browser
          .sendCommand('Browser.close')
          .timeout(const Duration(seconds: 2));
    } catch (_) {}
    final exitedGracefully = await _waitForExit(
      _process,
      const Duration(seconds: 2),
    );
    if (!exitedGracefully) {
      await _terminateProcess(_process);
    }
    await _stderrSubscription?.cancel();
    await _safeCloseConnection(_page);
    await _safeCloseConnection(_browser);
  }

  static Future<void> _safeCloseConnection(WipConnection conn) async {
    try {
      await conn.close().timeout(const Duration(seconds: 2));
    } catch (_) {}
  }

  static Future<void> _terminateProcess(Process process) async {
    process.kill();
    final exitedOnTerm = await _waitForExit(
      process,
      const Duration(seconds: 2),
    );
    if (exitedOnTerm) return;

    process.kill(ProcessSignal.sigkill);
    await process.exitCode;
  }

  static Future<bool> _waitForExit(Process process, Duration timeout) async {
    var exited = true;
    await process.exitCode.timeout(
      timeout,
      onTimeout: () {
        exited = false;
        return -1;
      },
    );
    return exited;
  }
}

class _DevToolsStartup {
  const _DevToolsStartup({
    required this.wsUrl,
    required this.stderrSubscription,
  });

  final String wsUrl;
  final StreamSubscription<String> stderrSubscription;
}
