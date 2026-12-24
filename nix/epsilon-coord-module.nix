{ packageForSystem ? null, pwaPackageForSystem ? null }:
{ config, lib, pkgs, ... }:
let
  cfg = config.services.epsilon-coord;

  storeDirNormalized =
    let
      segs = builtins.filter (seg: seg != "" && seg != ".") (lib.splitString "/" builtins.storeDir);
    in
    "/" + lib.concatStringsSep "/" segs;

  # Canonical single-line absolute runtime path strictly outside /nix/store,
  # rejecting string context, control chars, traversal segments, and trailing slashes.
  isRuntimeAbsPath = p:
    let
      rawSegments = lib.splitString "/" (lib.removePrefix "/" p);
      hasCanonicalSegments =
        rawSegments != [ ]
        && builtins.all (seg: seg != "" && seg != "." && seg != "..") rawSegments;
      normSegments = builtins.filter (seg: seg != "" && seg != ".") rawSegments;
      normalized = "/" + lib.concatStringsSep "/" normSegments;
    in
    builtins.isString p
    && !(builtins.hasContext p)
    && !(lib.hasInfix "\n" p)
    && !(lib.hasInfix "\r" p)
    && builtins.match ".*[[:cntrl:]].*" p == null
    && lib.hasPrefix "/" p
    && !(lib.hasSuffix "/" p)
    && !(lib.hasInfix "//" p)
    && !(lib.hasInfix "/./" p)
    && !(lib.hasSuffix "/." p)
    && !(lib.hasInfix "/../" p)
    && !(lib.hasSuffix "/.." p)
    && hasCanonicalSegments
    && normalized != storeDirNormalized
    && !(lib.hasPrefix "${storeDirNormalized}/" normalized);

  # Safe credential path for systemd LoadCredential=id:path (no whitespace, quotes, backslash, colon, or '%').
  isSafeCredentialPath = p:
    isRuntimeAbsPath p
    && builtins.match ".*[[:space:][:cntrl:]\"'\\\\:%].*" p == null;

  # Validate IPv4 (four 0..255 octets) or unbracketed IPv6 literal.
  isValidIpv4 = addr:
    let
      parts = lib.splitString "." addr;
      isOctet = seg:
        builtins.match "^(0|[1-9][0-9]{0,2})$" seg != null
        && lib.toInt seg <= 255;
    in
    builtins.length parts == 4 && builtins.all isOctet parts;

  isValidIpv6 = addr:
    builtins.isString addr
    && !(builtins.hasContext addr)
    && lib.hasInfix ":" addr
    && builtins.match "^[0-9A-Fa-f:]+$" addr != null
    && !(lib.hasInfix ":::" addr)
    && !(builtins.match "^:[^:].*" addr != null)
    && !(builtins.match ".*[^:]:$" addr != null)
    && builtins.length (lib.splitString "::" addr) <= 2;

  isValidListenAddress = addr:
    builtins.isString addr
    && !(builtins.hasContext addr)
    && (isValidIpv4 addr || isValidIpv6 addr);

  isValidRelayUrl = url:
    builtins.isString url
    && !(builtins.hasContext url)
    && builtins.match "^https?://([^[:space:][:cntrl:]/:]+|\\[[0-9A-Fa-f:.]+])(:[0-9]+)?(/[^[:space:][:cntrl:]]*)?$" url != null;

  # Strict https:// or wss:// origin for --ui-allow-relay (zero whitespace, semicolons, control chars, or paths).
  isValidRelayOrigin = origin:
    builtins.isString origin
    && !(builtins.hasContext origin)
    && builtins.match "^(https|wss)://([A-Za-z0-9.-]+|\\[[0-9A-Fa-f:.]+])(:[0-9]{1,5})?$" origin != null;

  # Strict bare ASCII DNS hostname for --public-domain (no scheme, port, path, quotes, semicolons, whitespace, or control chars; max 253 chars).
  isValidPublicDomain = domain:
    let
      labels = lib.splitString "." domain;
      isLabel = l:
        let
          len = builtins.stringLength l;
        in
        len >= 1
        && len <= 63
        && builtins.match "^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?$" l != null;
      tld = if labels != [ ] then lib.last labels else "";
    in
    builtins.isString domain
    && !(builtins.hasContext domain)
    && builtins.stringLength domain >= 3
    && builtins.stringLength domain <= 253
    && builtins.match ".*[[:space:][:cntrl:]\"'\\\\;/:%?#@].*" domain == null
    && builtins.length labels >= 2
    && builtins.all isLabel labels
    && builtins.match ".*[A-Za-z].*" tld != null;

  # Canonical single-line absolute directory path for --serve-ui (read-only; may live in /nix/store or /srv).
  isSafeUiDirPath = p:
    let
      rawSegments = lib.splitString "/" (lib.removePrefix "/" p);
      hasCanonicalSegments =
        rawSegments != [ ]
        && builtins.all (seg: seg != "" && seg != "." && seg != "..") rawSegments;
    in
    builtins.isString p
    && !(lib.hasInfix "\n" p)
    && !(lib.hasInfix "\r" p)
    && builtins.match ".*[[:space:][:cntrl:]\"'\\\\;%].*" p == null
    && lib.hasPrefix "/" p
    && !(lib.hasSuffix "/" p)
    && !(lib.hasInfix "//" p)
    && !(lib.hasInfix "/./" p)
    && !(lib.hasSuffix "/." p)
    && !(lib.hasInfix "/../" p)
    && !(lib.hasSuffix "/.." p)
    && hasCanonicalSegments;

  isSafeToken = s:
    builtins.isString s
    && !(builtins.hasContext s)
    && s != ""
    && builtins.match ".*[[:space:][:cntrl:]].*" s == null;

  # Resolve StateDirectory relative path under /var/lib/ (e.g. "/var/lib/epsilon-coord" -> "epsilon-coord").
  stateDirRel =
    let
      rel = lib.removePrefix "/var/lib/" cfg.stateDir;
    in
    if
      isRuntimeAbsPath cfg.stateDir
      && lib.hasPrefix "/var/lib/" cfg.stateDir
      && rel != ""
      && builtins.match "^[A-Za-z0-9._/-]+$" rel != null
    then
      rel
    else
      null;

  bindAddr =
    if lib.hasInfix ":" cfg.listenAddress then
      "[${cfg.listenAddress}]:${toString cfg.port}"
    else
      "${cfg.listenAddress}:${toString cfg.port}";

  escapeSystemdExecArg = arg:
    builtins.replaceStrings [ "%" "$" ] [ "%%" "$$" ] (builtins.toJSON (toString arg));

  escapeSystemdExecArgs = args:
    lib.concatMapStringsSep " " escapeSystemdExecArg args;

  serveUiDirArg =
    if cfg.serveUi.package != null then
      "${cfg.serveUi.package}"
    else
      cfg.serveUi.uiDir;

  execArgs =
    [
      "${cfg.package}/bin/epsilon-coord"
      "--bind"
      bindAddr
      "--mode"
      cfg.mode
      "--state-dir"
      cfg.stateDir
      "--pow-bits"
      (toString cfg.powBits)
      "--max-mailbox-bytes"
      (toString cfg.maxMailboxBytes)
      "--max-pin-attempts"
      (toString cfg.maxPinAttempts)
      "--pin-ttl-seconds"
      (toString cfg.pinTtlSeconds)
      "--max-connections"
      (toString cfg.maxConnections)
    ]
    ++ lib.optionals cfg.trustForwardedFor [ "--trust-forwarded-for" ]
    ++ lib.optionals (cfg.relayUrl != null) [ "--relay-url" cfg.relayUrl ]
    ++ lib.optionals (cfg.publicDomain != null) [ "--public-domain" cfg.publicDomain ]
    ++ lib.concatMap (node: [ "--allow-node" node ]) cfg.allowNodes
    ++ lib.concatMap (ca: [ "--allow-ca" ca ]) cfg.allowCas
    ++ lib.optionals cfg.serveUi.enable (
      [
        "--serve-ui"
        serveUiDirArg
        "--ui-loopback-port"
        (toString cfg.serveUi.loopbackPort)
      ]
      ++ lib.concatMap (origin: [ "--ui-allow-relay" origin ]) cfg.serveUi.allowRelays
      ++ lib.optionals cfg.serveUi.allowAnyWss [ "--ui-allow-any-wss" ]
    );

  execStart =
    escapeSystemdExecArgs execArgs
    + lib.optionalString (cfg.accessTokenFile != null) " \"--access-token-file\" \"%d/access-token\"";
in
{
  options.services.epsilon-coord = {
    enable = lib.mkEnableOption "epsilon-coord trustless global coordinator service";

    package = lib.mkOption {
      type = lib.types.package;
      default =
        if packageForSystem != null then
          packageForSystem pkgs.stdenv.hostPlatform.system
        else
          pkgs.epsilon-coord;
      defaultText = lib.literalExpression "pkgs.epsilon-coord";
      description = "Package providing the `epsilon-coord` binary.";
    };

    listenAddress = lib.mkOption {
      type = lib.types.nonEmptyStr;
      default = "127.0.0.1";
      description = "IPv4 or unbracketed IPv6 listen address for `epsilon-coord` (IPv6 literals are bracketed automatically in `--bind`).";
    };

    port = lib.mkOption {
      type = lib.types.port;
      default = 7777;
      description = "TCP listen port for `epsilon-coord` HTTP/WebSocket traffic.";
    };

    stateDir = lib.mkOption {
      type = lib.types.nonEmptyStr;
      default = "/var/lib/epsilon-coord";
      description = "Canonical runtime state directory under `/var/lib/` (mapped to systemd `StateDirectory`).";
    };

    mode = lib.mkOption {
      type = lib.types.enum [ "private" "open" ];
      default = "private";
      description = "Operator hosting mode: `private` (token/node/CA gated) or `open` (Kind-Soul PoW + rate limits).";
    };

    accessTokenFile = lib.mkOption {
      type = lib.types.nullOr lib.types.nonEmptyStr;
      default = null;
      description = "Runtime path outside `/nix/store` to a bearer access token secret file (loaded via systemd `LoadCredential` so `DynamicUser = true` can read `0400 root:root` agenix/sops secrets).";
    };

    allowNodes = lib.mkOption {
      type = lib.types.listOf lib.types.nonEmptyStr;
      default = [ ];
      description = "Allowed Ed25519 nodes in `<peer_id>:<pubkey_hex>` or `<64-hex-pubkey>` format (Private mode).";
    };

    allowCas = lib.mkOption {
      type = lib.types.listOf lib.types.nonEmptyStr;
      default = [ ];
      description = "Allowed Personal Mesh root CA 64-hex Ed25519 public keys (Private mode).";
    };

    powBits = lib.mkOption {
      type = lib.types.ints.between 0 32;
      default = 12;
      description = "Stateless Proof-of-Work leading zero bits required in `open` hosting mode.";
    };

    trustForwardedFor = lib.mkOption {
      type = lib.types.bool;
      default = false;
      description = "Trust the rightmost valid IP in `X-Forwarded-For` when deployed behind a trusted reverse proxy such as nginx.";
    };

    maxMailboxBytes = lib.mkOption {
      type = lib.types.ints.positive;
      default = 33554432;
      description = "Maximum total bytes retained across all blinded encrypted mailboxes.";
    };

    maxPinAttempts = lib.mkOption {
      type = lib.types.ints.between 1 10;
      default = 3;
      description = "Maximum failed pairing PIN attempts before permanently burning a pairing slot (`410 Gone`).";
    };

    pinTtlSeconds = lib.mkOption {
      type = lib.types.ints.between 1 900;
      default = 300;
      description = "Default pairing slot TTL in seconds.";
    };

    relayUrl = lib.mkOption {
      type = lib.types.nullOr lib.types.nonEmptyStr;
      default = null;
      description = "Optional `http://` or `https://` `iroh-relay` URL advertised via `/v1/info`.";
    };

    publicDomain = lib.mkOption {
      type = lib.types.nullOr lib.types.nonEmptyStr;
      default = null;
      description = "Optional bare public DNS hostname (e.g. `coord.example.com`) served at `GET /.well-known/epsilon.json` (`--public-domain`).";
    };

    maxConnections = lib.mkOption {
      type = lib.types.ints.positive;
      default = 256;
      description = "Maximum concurrent TCP/WebSocket connections enforced on the accept loop.";
    };

    serveUi = {
      enable = lib.mkEnableOption "static PWA WebUI hosting on epsilon-coord (`--serve-ui`)";

      package = lib.mkOption {
        type = lib.types.nullOr lib.types.package;
        default =
          if pwaPackageForSystem != null then
            pwaPackageForSystem pkgs.stdenv.hostPlatform.system
          else
            null;
        defaultText = lib.literalExpression "null";
        description = "Optional Nix package directory containing pre-built static PWA WebUI assets (`index.html`, `app.js`, `style.css`, `epsilon_web_ui.wasm`, etc.). Mutually exclusive with `serveUi.uiDir`.";
      };

      uiDir = lib.mkOption {
        type = lib.types.nullOr lib.types.nonEmptyStr;
        default = null;
        description = "Optional explicit canonical directory path containing static PWA WebUI assets. Mutually exclusive with `serveUi.package`.";
      };

      loopbackPort = lib.mkOption {
        type = lib.types.ints.between 0 65535;
        default = 29471;
        description = "Base loopback WebSocket port allowed in hosted UI CSP `connect-src` (`P`, `P+1`, `P+2`; `0` omits loopback WebSocket origins).";
      };

      allowRelays = lib.mkOption {
        type = lib.types.listOf lib.types.nonEmptyStr;
        default = [ ];
        description = "Additional explicitly allowed `https://` or `wss://` relay origins emitted in hosted UI CSP `connect-src`.";
      };

      allowAnyWss = lib.mkOption {
        type = lib.types.bool;
        default = false;
        description = "Opt-in flag emitting `wss:` in hosted UI CSP `connect-src` for universal launchers or Blind-Relay-Only hosts.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = stateDirRel != null;
        message = "services.epsilon-coord.stateDir must be a canonical runtime path under /var/lib/ strictly outside /nix/store (e.g. /var/lib/epsilon-coord).";
      }
      {
        assertion = cfg.accessTokenFile == null || isSafeCredentialPath cfg.accessTokenFile;
        message = "services.epsilon-coord.accessTokenFile must be a canonical runtime path strictly outside /nix/store without whitespace, quotes, colons, '%', or control characters.";
      }
      {
        assertion = isValidListenAddress cfg.listenAddress;
        message = "services.epsilon-coord.listenAddress must be a valid IPv4 or unbracketed IPv6 literal.";
      }
      {
        assertion = cfg.relayUrl == null || isValidRelayUrl cfg.relayUrl;
        message = "services.epsilon-coord.relayUrl must be a valid single-line http(s):// URL.";
      }
      {
        assertion = cfg.publicDomain == null || isValidPublicDomain cfg.publicDomain;
        message = "services.epsilon-coord.publicDomain must be a valid bare ASCII DNS hostname (max 253 chars, no scheme, port, path, whitespace, quotes, semicolons, or control characters).";
      }
      {
        assertion = builtins.all isSafeToken cfg.allowNodes;
        message = "services.epsilon-coord.allowNodes entries must be non-empty strings without whitespace or control characters.";
      }
      {
        assertion = builtins.all isSafeToken cfg.allowCas;
        message = "services.epsilon-coord.allowCas entries must be non-empty strings without whitespace or control characters.";
      }
      {
        assertion =
          cfg.mode != "private"
          || cfg.accessTokenFile != null
          || cfg.allowNodes != [ ]
          || cfg.allowCas != [ ];
        message = "services.epsilon-coord requires at least one authentication mechanism (accessTokenFile, allowNodes, or allowCas) when mode = \"private\".";
      }
      {
        assertion =
          !cfg.serveUi.enable
          || ((cfg.serveUi.package != null) != (cfg.serveUi.uiDir != null));
        message = "services.epsilon-coord.serveUi requires setting exactly one of serveUi.package or serveUi.uiDir when serveUi.enable = true (neither both nor neither).";
      }
      {
        assertion = cfg.serveUi.uiDir == null || isSafeUiDirPath cfg.serveUi.uiDir;
        message = "services.epsilon-coord.serveUi.uiDir must be a canonical single-line absolute directory path without traversal segments, whitespace, quotes, semicolons, '%', or control characters.";
      }
      {
        assertion = builtins.all isValidRelayOrigin cfg.serveUi.allowRelays;
        message = "services.epsilon-coord.serveUi.allowRelays entries must be strict https:// or wss:// origins without paths, whitespace, semicolons, or control characters.";
      }
    ];

    systemd.services.epsilon-coord = {
      description = "epsilon-coord trustless global coordinator";
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      wantedBy = [ "multi-user.target" ];

      serviceConfig = {
        Type = "simple";
        DynamicUser = true;
        StateDirectory = stateDirRel;
        StateDirectoryMode = "0700";
        UMask = "0077";
        ExecStart = execStart;
        Restart = "on-failure";
        RestartSec = "5s";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        CapabilityBoundingSet = "";
        LockPersonality = true;
        RestrictAddressFamilies = [ "AF_INET" "AF_INET6" ];
        LoadCredential = lib.optional (cfg.accessTokenFile != null) "access-token:${cfg.accessTokenFile}";
      };
    };
  };
}
