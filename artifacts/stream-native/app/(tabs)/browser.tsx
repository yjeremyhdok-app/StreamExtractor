import React, { useRef, useState, useCallback } from "react";
import {
  View, Text, StyleSheet, TextInput, TouchableOpacity,
  FlatList, Platform, ActivityIndicator, Animated, ScrollView, Dimensions, Linking,
} from "react-native";
import { useSafeAreaInsets } from "react-native-safe-area-context";
import { Feather } from "@expo/vector-icons";
import * as Clipboard from "expo-clipboard";
import * as Haptics from "expo-haptics";
import { useColors } from "@/hooks/useColors";

interface DetectedLink {
  url: string;
  type: string;
}

interface DetectedKey {
  method: string;      // AES-128 | SAMPLE-AES | clearkey | widevine | fairplay
  keyUri: string;      // URI from #EXT-X-KEY or license server
  keyHex: string;      // actual key bytes as hex (if captured)
  kidHex: string;      // Key ID hex (from PSSH or ClearKey)
  iv: string;          // IV from #EXT-X-KEY if present
  label: string;       // human-readable description
  kids: string[];      // KIDs from PSSH (may be multiple)
  contentId: string;   // FairPlay skd:// content ID
  licenseUrl: string;  // License server URL (captured from XHR)
}

// ─── Injected JS ──────────────────────────────────────────────────────────────
const INJECTED_JS = `
(function() {
  if (window.__streamInterceptorActive) return;
  window.__streamInterceptorActive = true;

  var detectedStreams = new Set();
  var detectedKeyUris = new Set();
  var mseSegmentBases = new Set();
  var _xhrCount = 0; var _fetchCount = 0;

  function post(msg) {
    try { window.ReactNativeWebView.postMessage(JSON.stringify(msg)); } catch(e) {}
  }

  // ── Diagnostic ping — confirms script is running ──
  post({ type: 'ping', ts: Date.now() });

  // ── Stream URL helpers ──
  function isStream(url) {
    if (!url || typeof url !== 'string' || url.length < 10 || url.indexOf('http') !== 0) return false;
    var l = url.toLowerCase();
    // strip query/hash for extension check
    var path = l.split('?')[0].split('#')[0];
    return path.indexOf('.m3u8') !== -1 || path.indexOf('.mpd') !== -1
      || path.indexOf('.flv') !== -1 || path.indexOf('.mp4') !== -1
      || path.indexOf('.ts') !== -1 || path.indexOf('.webm') !== -1
      || (l.indexOf('manifest') !== -1 && l.indexOf('.js') === -1)
      || (l.indexOf('playlist') !== -1 && l.indexOf('.js') === -1)
      || l.indexOf('/hls/') !== -1 || l.indexOf('/dash/') !== -1
      || l.indexOf('/stream/') !== -1 || l.indexOf('segment') !== -1
      || l.indexOf('chunklist') !== -1 || l.indexOf('live.m3u8') !== -1;
  }

  function streamType(url) {
    var l = url.toLowerCase().split('?')[0];
    if (l.indexOf('.m3u8') !== -1) return 'm3u8';
    if (l.indexOf('.mpd') !== -1) return 'dash';
    if (l.indexOf('.flv') !== -1) return 'flv';
    if (l.indexOf('.mp4') !== -1) return 'mp4';
    if (l.indexOf('.ts') !== -1) return 'm3u8';
    if (l.indexOf('.webm') !== -1) return 'webm';
    if (l.indexOf('manifest') !== -1) return 'dash';
    return 'stream';
  }

  function sendStream(url) {
    if (!url) return;
    var clean = String(url).split('#')[0].trim();
    if (!clean || detectedStreams.has(clean) || !isStream(clean)) return;
    detectedStreams.add(clean);
    post({ type: 'stream', url: clean, kind: streamType(clean) });
  }

  // ── Key helpers ──
  function bufToHex(buf) {
    return Array.from(new Uint8Array(buf)).map(function(b){ return ('0'+b.toString(16)).slice(-2); }).join('');
  }

  function parseM3U8Keys(text, baseUrl) {
    if (!text || text.indexOf('#EXT-X-KEY') === -1) return;
    var lines = text.split(/\\r?\\n/);
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i];
      if (line.indexOf('#EXT-X-KEY') !== 0) continue;
      var methodM = line.match(/METHOD=([^,]+)/);
      var uriM = line.match(/URI="([^"]+)"/);
      var ivM = line.match(/IV=([^,\\s]+)/);
      if (!methodM) continue;
      var method = methodM[1];
      var uri = uriM ? uriM[1] : '';
      var iv = ivM ? ivM[1] : '';
      if (uri && uri.indexOf('http') !== 0) {
        try { uri = new URL(uri, baseUrl || window.location.href).href; } catch(e) {}
      }
      if (method === 'NONE') continue;
      if (uri && !detectedKeyUris.has(uri)) {
        detectedKeyUris.add(uri);
        var ml = method.toLowerCase();
        // FairPlay / Widevine dùng license protocol riêng — không fetch được bằng HTTP thường
        if (ml.indexOf('fps') !== -1 || ml.indexOf('fairplay') !== -1 || ml.indexOf('widevine') !== -1) {
          post({ type: 'key', method: method, keyUri: uri, keyHex: '', iv: iv, label: method + ' (DRM — không lấy được key)' });
        } else {
          // Fetch với timeout 5s
          var _fetch = window.__origFetch || window.fetch;
          var ctrl = typeof AbortController !== 'undefined' ? new AbortController() : null;
          var timer = ctrl ? setTimeout(function(){ ctrl.abort(); }, 5000) : null;
          _fetch(uri, { credentials: 'include', signal: ctrl ? ctrl.signal : undefined })
            .then(function(r){ if(timer) clearTimeout(timer); return r.arrayBuffer(); })
            .then(function(buf){
              post({ type: 'key', method: method, keyUri: uri, keyHex: bufToHex(buf), iv: iv, label: method + ' key' });
            })
            .catch(function(){
              if(timer) clearTimeout(timer);
              post({ type: 'key', method: method, keyUri: uri, keyHex: '', iv: iv, label: method + ' key (URI only)' });
            });
        }
      }
    }
  }

  // ── Scan text for streams + keys ──
  function scanText(text, sourceUrl) {
    if (!text || text.length < 4) return;
    // Stream URLs in JSON/HTML
    var rx = /https?:\\/\\/[^\\s"'<>\\\\]+\\.m3u8(?:\\?[^\\s"'<>\\\\]*)?/gi;
    var m;
    while ((m = rx.exec(text)) !== null) sendStream(m[0]);
    var rx2 = /https?:\\/\\/[^\\s"'<>\\\\]+\\.mpd(?:\\?[^\\s"'<>\\\\]*)?/gi;
    while ((m = rx2.exec(text)) !== null) sendStream(m[0]);
    // JSON field scan
    try { scanJsonObj(JSON.parse(text), 0); } catch(e) {}
    // M3U8 key parsing
    if (text.indexOf('#EXTM3U') !== -1 || text.indexOf('#EXT-X-') !== -1) {
      parseM3U8Keys(text, sourceUrl);
    }
  }

  function scanJsonObj(obj, depth) {
    if (depth > 6 || !obj) return;
    if (typeof obj === 'string') { sendStream(obj); return; }
    if (Array.isArray(obj)) { obj.forEach(function(v){ scanJsonObj(v, depth+1); }); return; }
    if (typeof obj === 'object') {
      Object.keys(obj).forEach(function(k) {
        var v = obj[k];
        if (typeof v === 'string' && v.indexOf('http') === 0) sendStream(v);
        else scanJsonObj(v, depth+1);
      });
    }
  }

  // ── 1. XHR interceptor ──
  var OrigXHR = window.XMLHttpRequest;
  function PatchedXHR() {
    var xhr = new OrigXHR();
    var _url = '';
    var origOpen = xhr.open.bind(xhr);
    xhr.open = function(method, url) {
      _url = String(url);
      _xhrCount++;
      // Post first 3 XHR URLs as debug (so we know interceptor fires)
      if (_xhrCount <= 3) post({ type: 'net', kind: 'xhr', n: _xhrCount, url: _url.slice(0, 100) });
      sendStream(_url);
      return origOpen.apply(xhr, arguments);
    };
    xhr.addEventListener('load', function() {
      try {
        if (xhr.responseType === '' || xhr.responseType === 'text') scanText(xhr.responseText, _url);
      } catch(e) {}
      // License server detection (FairPlay/Widevine) — exclude analytics/tracking domains
      try {
        var ul = _url.toLowerCase();
        var isAnalytics = ul.indexOf('google-analytics') !== -1 || ul.indexOf('doubleclick') !== -1
          || ul.indexOf('analytics') !== -1 || ul.indexOf('tracking') !== -1 || ul.indexOf('gtag') !== -1;
        if (!isAnalytics && _url && (ul.indexOf('license') !== -1 || ul.indexOf('fairplay') !== -1
          || ul.indexOf('/drm/') !== -1 || ul.indexOf('keydelivery') !== -1
          || ul.indexOf('widevine') !== -1 || ul.indexOf('keyserver') !== -1
          || ul.indexOf('/key/') !== -1 || ul.indexOf('ckc') !== -1)) {
          post({ type: 'fps_license', url: _url, status: xhr.status });
        }
      } catch(e2) {}
    });
    return xhr;
  }
  PatchedXHR.prototype = OrigXHR.prototype;
  window.XMLHttpRequest = PatchedXHR;

  // ── 2. fetch interceptor ──
  var origFetch = window.fetch;
  window.__origFetch = origFetch;  // expose for key fetching below
  window.fetch = function(input, init) {
    var url = typeof input === 'string' ? input
      : (input instanceof URL) ? input.href
      : (input && input.url) || '';
    _fetchCount++;
    // Post first 3 fetch URLs as debug
    if (_fetchCount <= 3) post({ type: 'net', kind: 'fetch', n: _fetchCount, url: url.slice(0, 100) });
    sendStream(url);
    var p = origFetch.apply(this, arguments);
    p.then(function(res) {
      try { var clone = res.clone(); clone.text().then(function(t){ scanText(t, url); }).catch(function(){}); } catch(e) {}
      // License server detection via fetch — exclude analytics
      try {
        var ul2 = url.toLowerCase();
        var isAnal = ul2.indexOf('google-analytics') !== -1 || ul2.indexOf('doubleclick') !== -1
          || ul2.indexOf('analytics') !== -1 || ul2.indexOf('tracking') !== -1 || ul2.indexOf('gtag') !== -1;
        if (!isAnal && url && (ul2.indexOf('license') !== -1 || ul2.indexOf('fairplay') !== -1
          || ul2.indexOf('/drm/') !== -1 || ul2.indexOf('keydelivery') !== -1
          || ul2.indexOf('widevine') !== -1 || ul2.indexOf('keyserver') !== -1
          || ul2.indexOf('/key/') !== -1 || ul2.indexOf('ckc') !== -1)) {
          post({ type: 'fps_license', url: url, status: res.status });
        }
      } catch(e2) {}
    }).catch(function(){});
    return p;
  };

  // ── 3. video.src setter ──
  try {
    var desc = Object.getOwnPropertyDescriptor(HTMLMediaElement.prototype, 'src');
    if (desc && desc.set) {
      Object.defineProperty(HTMLMediaElement.prototype, 'src', {
        get: desc.get, configurable: true,
        set: function(u) { sendStream(String(u)); return desc.set.call(this, u); }
      });
    }
  } catch(e) {}

  // ── 4. setAttribute ──
  var origSetAttr = Element.prototype.setAttribute;
  Element.prototype.setAttribute = function(name, value) {
    if ((name === 'src' || name === 'data-src') && this.tagName &&
        (this.tagName === 'VIDEO' || this.tagName === 'SOURCE')) {
      sendStream(String(value));
    }
    return origSetAttr.apply(this, arguments);
  };

  // ── 5. Hls.js ──
  function patchHls(Hls) {
    if (!Hls || Hls.__patched) return; Hls.__patched = true;
    var orig = Hls.prototype.loadSource;
    if (orig) Hls.prototype.loadSource = function(u) { sendStream(String(u)); return orig.apply(this, arguments); };
  }
  var hc = setInterval(function(){ if(window.Hls){ patchHls(window.Hls); clearInterval(hc); } }, 200);
  setTimeout(function(){ clearInterval(hc); }, 30000);

  // ── 6. Shaka Player ──
  function patchShaka() {
    if (!window.shaka || !window.shaka.Player || window.shaka.Player.__patched) return;
    window.shaka.Player.__patched = true;
    var orig = window.shaka.Player.prototype.load;
    if (orig) window.shaka.Player.prototype.load = function(u) { sendStream(String(u)); return orig.apply(this, arguments); };
  }
  var sc = setInterval(function(){ if(window.shaka){ patchShaka(); clearInterval(sc); } }, 200);
  setTimeout(function(){ clearInterval(sc); }, 30000);

  // ── 6b. DOM scan on load — bắt src có sẵn trong HTML ──
  function domScan() {
    try {
      // video/source[src]
      var els = document.querySelectorAll('video[src],source[src]');
      for (var i = 0; i < els.length; i++) sendStream(els[i].getAttribute('src') || '');
      // scan all script[type=application/json] & __NEXT_DATA__ etc.
      var scripts = document.querySelectorAll('script');
      for (var j = 0; j < scripts.length; j++) {
        var t = scripts[j].textContent || '';
        if (t.length > 20 && t.length < 500000) scanText(t, window.location.href);
      }
      // scan meta tags with content URLs
      var metas = document.querySelectorAll('meta[content]');
      for (var k = 0; k < metas.length; k++) sendStream(metas[k].getAttribute('content') || '');
    } catch(e) {}
  }
  // Run after DOM ready + again after 2s for SPAs
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', domScan);
  } else {
    domScan();
  }
  setTimeout(domScan, 2000);
  setTimeout(domScan, 5000);

  // ── 7. DRM Engine (var expressions — safe on all iOS JavaScriptCore versions) ──
  var bufToHexFull = function(buf) {
    return Array.from(new Uint8Array(buf)).map(function(b){ return ('0'+b.toString(16)).slice(-2); }).join('');
  };
  var b64urlToHex = function(b64) {
    try {
      var b = b64.replace(/-/g,'+').replace(/_/g,'/');
      while (b.length % 4) b += '=';
      var bin = atob(b); var hex = '';
      for (var _i=0;_i<bin.length;_i++) hex += ('0'+bin.charCodeAt(_i).toString(16)).slice(-2);
      return hex;
    } catch(e) { return ''; }
  };
  var extractKidsFromPSSH = function(ab) {
    var kids = [];
    try {
      var dv = new DataView(ab instanceof ArrayBuffer ? ab : ab.buffer);
      var off = 0;
      while (off < dv.byteLength - 8) {
        var boxSize = dv.getUint32(off);
        var boxType = String.fromCharCode(dv.getUint8(off+4),dv.getUint8(off+5),dv.getUint8(off+6),dv.getUint8(off+7));
        if (boxType === 'pssh' && boxSize > 32) {
          var ver = dv.getUint8(off + 8);
          if (ver >= 1) {
            var kidCount = dv.getUint32(off + 28);
            for (var _k = 0; _k < kidCount && _k < 16; _k++) {
              var kidOff = off + 32 + _k * 16;
              var kid = '';
              for (var _j = 0; _j < 16; _j++) kid += ('0'+dv.getUint8(kidOff+_j).toString(16)).slice(-2);
              if (kids.indexOf(kid) === -1) kids.push(kid);
            }
          }
        }
        if (boxSize <= 0) break;
        off += boxSize;
      }
    } catch(e) {}
    return kids;
  };
  try {
    if (navigator.requestMediaKeySystemAccess) {
      var origRMKSA = navigator.requestMediaKeySystemAccess.bind(navigator);
      navigator.requestMediaKeySystemAccess = function(keySystem, configs) {
        var p = origRMKSA(keySystem, configs);
        p.then(function(access) {
          var origCMKS = access.createMediaKeys.bind(access);
          access.createMediaKeys = function() {
            return origCMKS().then(function(mk) {
              var origCMKSession = mk.createSession.bind(mk);
              mk.createSession = function(sessionType) {
                var session = origCMKSession(sessionType);
                var origGR = session.generateRequest.bind(session);
                session.generateRequest = function(initDataType, initData) {
                  try {
                    var ab = initData instanceof ArrayBuffer ? initData : (initData.buffer ? initData.buffer : initData);
                    var kids = extractKidsFromPSSH(ab);
                    var contentId = '';
                    if (initDataType === 'skd' || (kids.length === 0 && initData.byteLength < 512)) {
                      try {
                        var str2 = new TextDecoder('utf-8',{fatal:false}).decode(ab);
                        var sIdx = str2.indexOf('skd://');
                        if (sIdx !== -1) {
                          contentId = str2.substring(sIdx);
                          var nIdx = contentId.indexOf(String.fromCharCode(0));
                          if (nIdx !== -1) contentId = contentId.slice(0, nIdx);
                          contentId = contentId.trim();
                        }
                      } catch(e2) {}
                    }
                    post({ type: 'drm', keySystem: keySystem, initDataType: initDataType, kids: kids, contentId: contentId });
                  } catch(e) {}
                  return origGR(initDataType, initData);
                };
                var origUpdate = session.update.bind(session);
                session.update = function(response) {
                  try {
                    var rtext = new TextDecoder().decode(response instanceof ArrayBuffer ? response : response.buffer || response);
                    var rjson = JSON.parse(rtext);
                    if (rjson.keys && Array.isArray(rjson.keys)) {
                      rjson.keys.forEach(function(rk) {
                        var keyHex = rk.k ? b64urlToHex(rk.k) : '';
                        var kidHex = rk.kid ? b64urlToHex(rk.kid) : '';
                        if (keyHex) post({ type: 'clearkey', kidHex: kidHex, keyHex: keyHex });
                      });
                    }
                  } catch(e) {}
                  return origUpdate(response);
                };
                return session;
              };
              return mk;
            });
          };
          return access;
        }).catch(function(){});
        return p;
      };
    }
  } catch(e) {}

  // ── 7b. WebKit FairPlay (var expressions — no function declarations in blocks) ──
  var decodeFPSContentId = function(data) {
    try {
      var u8 = data instanceof Uint8Array ? data : new Uint8Array(data.buffer || data);
      var dstr = '';
      try { dstr = new TextDecoder('utf-8',{fatal:false}).decode(u8); } catch(e) {}
      var di = dstr.indexOf('skd://');
      if (di !== -1) { var de = dstr.indexOf(String.fromCharCode(0),di); return dstr.slice(di, de !== -1 ? de : undefined).trim(); }
      var lat = '';
      for (var _li=0;_li<Math.min(u8.length,512);_li++) lat += String.fromCharCode(u8[_li]);
      var li2 = lat.indexOf('skd://');
      if (li2 !== -1) { var le2 = lat.indexOf(String.fromCharCode(0),li2); return lat.slice(li2, le2 !== -1 ? le2 : undefined).trim(); }
    } catch(e) {}
    return '';
  };
  try {
    var _watchedVideos = new WeakSet();
    var _watchVideo = function(v) {
      if (_watchedVideos.has(v)) return;
      _watchedVideos.add(v);
      v.addEventListener('webkitneedkey', function(e) {
        try { post({ type: 'fps_needkey', contentId: decodeFPSContentId(e.initData) }); } catch(ex) {}
      });
    };
    var _existingVids = document.querySelectorAll('video');
    for (var _vi=0;_vi<_existingVids.length;_vi++) _watchVideo(_existingVids[_vi]);
    new MutationObserver(function(muts) {
      muts.forEach(function(m) {
        m.addedNodes.forEach(function(node) {
          if (node.tagName === 'VIDEO') _watchVideo(node);
          if (node.querySelectorAll) { var vs=node.querySelectorAll('video'); for(var _vj=0;_vj<vs.length;_vj++) _watchVideo(vs[_vj]); }
        });
      });
    }).observe(document.documentElement, { childList:true, subtree:true });
    if (typeof HTMLMediaElement !== 'undefined' && HTMLMediaElement.prototype.webkitSetMediaKeys) {
      var origWSMK = HTMLMediaElement.prototype.webkitSetMediaKeys;
      HTMLMediaElement.prototype.webkitSetMediaKeys = function(keys) {
        try { if (keys && keys.keySystem) post({ type:'key', method:keys.keySystem, keyUri:'', keyHex:'', iv:'', label:'WebKit DRM: '+keys.keySystem }); } catch(ex) {}
        return origWSMK.apply(this, arguments);
      };
    }
  } catch(e) {}

  // ── 8. MSE — Media Source Extensions (bắt link ẩn qua SourceBuffer) ──
  try {
    if (window.MediaSource) {
      var origAddSourceBuffer = MediaSource.prototype.addSourceBuffer;
      MediaSource.prototype.addSourceBuffer = function(mime) {
        var sb = origAddSourceBuffer.apply(this, arguments);
        var origAppend = sb.appendBuffer.bind(sb);
        sb.appendBuffer = function(data) {
          try {
            // Scan ArrayBuffer for URLs
            var text = new TextDecoder('utf-8', { fatal: false }).decode(
              data instanceof ArrayBuffer ? data : data.buffer
            );
            scanText(text, window.location.href);
          } catch(e) {}
          return origAppend(data);
        };
        return sb;
      };
    }
  } catch(e) {}

  // ── 9. URL.createObjectURL — bắt MediaSource blob: URLs ──
  try {
    var origCreateObjectURL = URL.createObjectURL.bind(URL);
    URL.createObjectURL = function(obj) {
      var blobUrl = origCreateObjectURL(obj);
      if (obj instanceof MediaSource) {
        post({ type: 'mse_notice', message: 'Trang dùng MSE — đang theo dõi SourceBuffer segments...' });
      }
      return blobUrl;
    };
  } catch(e) {}

  // ── 10. WebSocket — một số stream dùng WS ──
  try {
    var OrigWS = window.WebSocket;
    window.WebSocket = function(url, protocols) {
      var u = String(url);
      if (u.indexOf('ws') === 0) {
        var httpUrl = u.replace(/^ws:/, 'http:').replace(/^wss:/, 'https:');
        sendStream(httpUrl);
        post({ type: 'stream', url: httpUrl, kind: 'ws' });
      }
      return protocols ? new OrigWS(url, protocols) : new OrigWS(url);
    };
    window.WebSocket.prototype = OrigWS.prototype;
    window.WebSocket.CONNECTING = OrigWS.CONNECTING;
    window.WebSocket.OPEN = OrigWS.OPEN;
    window.WebSocket.CLOSING = OrigWS.CLOSING;
    window.WebSocket.CLOSED = OrigWS.CLOSED;
  } catch(e) {}

  // ── 11. DOM scan ──
  function scanDOM() {
    document.querySelectorAll('video,source').forEach(function(el) {
      var src = el.src || el.getAttribute('src') || el.getAttribute('data-src') || '';
      if (src) sendStream(src);
    });
    document.querySelectorAll('script:not([src])').forEach(function(s) { scanText(s.textContent||'', window.location.href); });
  }
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', scanDOM);
  else scanDOM();
  new MutationObserver(function(){ scanDOM(); })
    .observe(document.documentElement, { childList: true, subtree: true, attributes: true, attributeFilter: ['src','data-src'] });

  true;
})();
`;

// ─── Helpers ──────────────────────────────────────────────────────────────────
function streamColor(type: string) {
  if (type === "m3u8") return "#00d4ff";
  if (type === "dash") return "#f59e0b";
  if (type === "mp4") return "#10b981";
  if (type === "ws") return "#f97316";
  return "#6b7280";
}
function keyColor(method: string) {
  const l = method.toLowerCase();
  if (l.includes("aes")) return "#a855f7";
  if (l.includes("widevine")) return "#ef4444";
  if (l.includes("fairplay")) return "#ef4444";
  if (l.includes("clearkey")) return "#f59e0b";
  return "#6b7280";
}

/** Rút gọn URL: host + 2 segment cuối của path để phân biệt các link giống nhau */
function shortUrl(url: string): string {
  try {
    const u = new URL(url);
    const host = u.hostname.replace(/^www\./, "");
    const parts = u.pathname.split("/").filter(Boolean);
    // Lấy tối đa 2 segment cuối để phân biệt (vd: VTV1_HD/index.m3u8)
    const tail = parts.slice(-2).join("/");
    if (!tail) return host;
    // Cắt bớt nếu quá dài
    const shortTail = tail.length > 32 ? tail.slice(0, 14) + "…" + tail.slice(-12) : tail;
    return host + "/" + shortTail;
  } catch {
    return url.slice(0, 45);
  }
}

// ─── Web fallback ─────────────────────────────────────────────────────────────
function WebFallback() {
  const colors = useColors();
  const insets = useSafeAreaInsets();
  return (
    <View style={[styles.container, styles.fallbackCenter, { backgroundColor: colors.background, paddingTop: insets.top }]}>
      <Feather name="smartphone" size={52} color={colors.primary} style={{ marginBottom: 20 }} />
      <Text style={[styles.fallbackTitle, { color: colors.foreground }]}>Mở trên Expo Go</Text>
      <Text style={[styles.fallbackSub, { color: colors.mutedForeground }]}>
        Trình duyệt tích hợp chỉ hoạt động trên thiết bị thật (iOS / Android).{"\n\n"}
        Quét QR code bằng <Text style={{ color: colors.primary }}>Expo Go</Text> để dùng tính năng này.
      </Text>
    </View>
  );
}

// ─── Native browser ───────────────────────────────────────────────────────────
function NativeBrowser() {
  const colors = useColors();
  const insets = useSafeAreaInsets();
  // eslint-disable-next-line @typescript-eslint/no-require-imports
  const { WebView } = require("react-native-webview") as typeof import("react-native-webview");

  const webViewRef = useRef<InstanceType<typeof WebView>>(null);
  const [url, setUrl] = useState("https://google.com");
  const [inputUrl, setInputUrl] = useState("https://google.com");
  const [canGoBack, setCanGoBack] = useState(false);
  const [canGoForward, setCanGoForward] = useState(false);
  const [loading, setLoading] = useState(false);
  const [links, setLinks] = useState<DetectedLink[]>([]);
  const [keys, setKeys] = useState<DetectedKey[]>([]);
  const [panelOpen, setPanelOpen] = useState(false);
  const [activeTab, setActiveTab] = useState<"streams" | "keys">("streams");
  const panelAnim = useRef(new Animated.Value(0)).current;
  const [jsActive, setJsActive] = useState(false);
  const [netDebug, setNetDebug] = useState<{kind: string; url: string}[]>([]);

  const totalFound = links.length + keys.length;

  const navigate = useCallback((target: string) => {
    let nav = target.trim();
    if (!nav) return;
    if (!nav.startsWith("http://") && !nav.startsWith("https://")) {
      nav = nav.includes(".") && !nav.includes(" ")
        ? "https://" + nav
        : "https://www.google.com/search?q=" + encodeURIComponent(nav);
    }
    setUrl(nav); setInputUrl(nav);
    setLinks([]); setKeys([]);
    setJsActive(false); setNetDebug([]);
    setPanelOpen(false);
    Animated.spring(panelAnim, { toValue: 0, useNativeDriver: false }).start();
  }, [panelAnim]);

  const handleMessage = useCallback((event: { nativeEvent: { data: string } }) => {
    try {
      const data = JSON.parse(event.nativeEvent.data) as {
        type: string; url?: string; kind?: string; n?: number;
        method?: string; keyUri?: string; keyHex?: string; iv?: string; label?: string;
      };

      // ── Diagnostic messages ──
      if (data.type === "ping") { setJsActive(true); return; }
      if (data.type === "net") {
        setNetDebug((prev) => prev.length < 6 ? [...prev, { kind: data.kind || "?", url: data.url || "" }] : prev);
        return;
      }

      if (data.type === "stream" && data.url) {
        Haptics.impactAsync(Haptics.ImpactFeedbackStyle.Light);
        setLinks((prev) => {
          if (prev.find((l) => l.url === data.url)) return prev;
          const next = [{ url: data.url!, type: data.kind || "stream" }, ...prev];
          if (next.length === 1) {
            setPanelOpen(true);
            setActiveTab("streams");
            Animated.spring(panelAnim, { toValue: 1, useNativeDriver: false, tension: 80, friction: 12 }).start();
          }
          return next;
        });
      }

      if (data.type === "key") {
        Haptics.impactAsync(Haptics.ImpactFeedbackStyle.Medium);
        setKeys((prev) => {
          const existing = prev.find((k) => k.keyUri === data.keyUri && k.method === data.method);
          if (existing) {
            if (data.keyHex && !existing.keyHex) {
              return prev.map((k) => k === existing ? { ...k, keyHex: data.keyHex! } : k);
            }
            return prev;
          }
          const entry: DetectedKey = {
            method: data.method || "unknown",
            keyUri: data.keyUri || "",
            keyHex: data.keyHex || "",
            kidHex: "",
            iv: data.iv || "",
            label: data.label || data.method || "key",
            kids: [],
            contentId: "",
            licenseUrl: "",
          };
          const next = [entry, ...prev];
          if (!panelOpen) {
            setPanelOpen(true);
            setActiveTab("keys");
            Animated.spring(panelAnim, { toValue: 1, useNativeDriver: false, tension: 80, friction: 12 }).start();
          }
          return next;
        });
      }

      // EME DRM analysis — KIDs from PSSH + FairPlay contentId
      if (data.type === "drm") {
        Haptics.impactAsync(Haptics.ImpactFeedbackStyle.Medium);
        setKeys((prev) => {
          const ks = (data as any).keySystem as string || "unknown";
          const kidsArr: string[] = (data as any).kids || [];
          const cid: string = (data as any).contentId || "";
          const existing = prev.find((k) => k.method === ks && k.label.startsWith("DRM:"));
          if (existing) {
            const merged = [...new Set([...existing.kids, ...kidsArr])];
            return prev.map((k) => k === existing ? {
              ...k, kids: merged,
              contentId: cid || k.contentId,
            } : k);
          }
          const entry: DetectedKey = {
            method: ks, keyUri: "", keyHex: "", kidHex: "",
            iv: "", label: "DRM: " + ks, kids: kidsArr,
            contentId: cid, licenseUrl: "",
          };
          const next = [entry, ...prev];
          if (!panelOpen) {
            setPanelOpen(true); setActiveTab("keys");
            Animated.spring(panelAnim, { toValue: 1, useNativeDriver: false, tension: 80, friction: 12 }).start();
          }
          return next;
        });
      }

      // EME ClearKey — actual key+KID captured from license response
      if (data.type === "clearkey") {
        Haptics.impactAsync(Haptics.ImpactFeedbackStyle.Heavy);
        setKeys((prev) => {
          const kh = (data as any).keyHex as string || "";
          const kid = (data as any).kidHex as string || "";
          const existing = prev.find((k) =>
            (k.method.toLowerCase().includes("clearkey") || k.label.startsWith("DRM:")) && kid && k.kids.includes(kid)
          );
          if (existing) {
            return prev.map((k) => k === existing ? { ...k, keyHex: kh, kidHex: kid } : k);
          }
          const entry: DetectedKey = {
            method: "ClearKey", keyUri: "", keyHex: kh, kidHex: kid,
            iv: "", label: "ClearKey (key extracted ✓)", kids: kid ? [kid] : [],
            contentId: "", licenseUrl: "",
          };
          return [entry, ...prev];
        });
      }

      // WebKit FairPlay webkitneedkey — Content ID from initData
      if (data.type === "fps_needkey") {
        const cid: string = (data as any).contentId || "";
        if (cid) {
          Haptics.impactAsync(Haptics.ImpactFeedbackStyle.Medium);
          setKeys((prev) => {
            const existing = prev.find((k) =>
              k.method.toLowerCase().includes("fps") || k.method.toLowerCase().includes("fairplay") ||
              k.label.startsWith("DRM: com.apple")
            );
            if (existing) {
              return prev.map((k) => k === existing ? { ...k, contentId: cid } : k);
            }
            const entry: DetectedKey = {
              method: "com.apple.fps", keyUri: "", keyHex: "", kidHex: "",
              iv: "", label: "FairPlay (Content ID bắt được)", kids: [],
              contentId: cid, licenseUrl: "",
            };
            return [entry, ...prev];
          });
        }
      }

      // XHR license server intercept — license URL
      if (data.type === "fps_license") {
        const lurl: string = (data as any).url || "";
        if (lurl) {
          setKeys((prev) => {
            const existing = prev.find((k) =>
              k.method.toLowerCase().includes("fps") || k.method.toLowerCase().includes("fairplay") ||
              k.label.startsWith("DRM: com.apple")
            );
            if (existing) {
              return prev.map((k) => k === existing ? { ...k, licenseUrl: lurl } : k);
            }
            return prev;
          });
        }
      }
    } catch { /* ignore */ }
  }, [panelAnim, panelOpen]);

  const togglePanel = () => {
    const to = panelOpen ? 0 : 1;
    setPanelOpen(!panelOpen);
    Animated.spring(panelAnim, { toValue: to, useNativeDriver: false, tension: 80, friction: 12 }).start();
  };

  const SCREEN_HEIGHT = Dimensions.get("window").height;
  const panelHeight = panelAnim.interpolate({ inputRange: [0, 1], outputRange: [0, Math.round(SCREEN_HEIGHT * 0.52)] });

  const copyText = async (text: string, label?: string) => {
    if (!text) return;
    await Clipboard.setStringAsync(text);
    Haptics.notificationAsync(Haptics.NotificationFeedbackType.Success);
  };

  return (
    <View style={[styles.container, { backgroundColor: colors.background }]}>
      {/* Toolbar */}
      <View style={[styles.toolbar, { paddingTop: insets.top + 6, backgroundColor: colors.background, borderBottomColor: colors.border }]}>
        <View style={styles.navRow}>
          <TouchableOpacity style={[styles.navBtn, { opacity: canGoBack ? 1 : 0.3 }]} onPress={() => webViewRef.current?.goBack()} disabled={!canGoBack}>
            <Feather name="chevron-left" size={22} color={colors.foreground} />
          </TouchableOpacity>
          <TouchableOpacity style={[styles.navBtn, { opacity: canGoForward ? 1 : 0.3 }]} onPress={() => webViewRef.current?.goForward()} disabled={!canGoForward}>
            <Feather name="chevron-right" size={22} color={colors.foreground} />
          </TouchableOpacity>

          <View style={[styles.urlBar, { backgroundColor: colors.card, borderColor: colors.border }]}>
            <Feather name="globe" size={13} color={colors.mutedForeground} style={{ marginRight: 5 }} />
            <TextInput
              style={[styles.urlInput, { color: colors.foreground }]}
              value={inputUrl}
              onChangeText={setInputUrl}
              onFocus={() => { /* keep current inputUrl */ }}
              onSubmitEditing={() => navigate(inputUrl)}
              placeholder="Nhập URL hoặc tìm kiếm..."
              placeholderTextColor={colors.mutedForeground}
              autoCapitalize="none"
              autoCorrect={false}
              keyboardType="url"
              returnKeyType="go"
              selectTextOnFocus
            />
            {loading
              ? <ActivityIndicator size="small" color={colors.primary} />
              : <TouchableOpacity onPress={() => webViewRef.current?.reload()}>
                  <Feather name="refresh-cw" size={15} color={colors.mutedForeground} />
                </TouchableOpacity>
            }
          </View>

          <TouchableOpacity style={styles.navBtn} onPress={togglePanel}>
            {totalFound > 0
              ? <View style={[styles.badge, { backgroundColor: colors.primary }]}>
                  <Text style={styles.badgeText}>{totalFound}</Text>
                </View>
              : <Feather name="radio" size={20} color={colors.mutedForeground} />
            }
          </TouchableOpacity>
        </View>
      </View>

      {/* WebView */}
      <WebView
        ref={webViewRef}
        source={{ uri: url }}
        style={{ flex: 1 }}
        injectedJavaScript={INJECTED_JS}
        injectedJavaScriptBeforeContentLoaded={INJECTED_JS}
        onMessage={handleMessage}
        onNavigationStateChange={(state) => {
          setCanGoBack(state.canGoBack);
          setCanGoForward(state.canGoForward);
          if (state.url && state.url !== "about:blank") { setInputUrl(state.url); }
        }}
        onLoadStart={() => setLoading(true)}
        onLoadEnd={() => setLoading(false)}
        onError={() => setLoading(false)}
        allowsInlineMediaPlayback
        mediaPlaybackRequiresUserAction={false}
        javaScriptEnabled
        domStorageEnabled
        sharedCookiesEnabled
        allowsBackForwardNavigationGestures={Platform.OS === "ios"}
        userAgent="Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1"
      />

      {/* Panel — in flex flow, không overlay WebView */}
      <Animated.View style={[styles.panel, { height: panelHeight, backgroundColor: colors.card, borderColor: colors.border }]}>
          {/* Tabs */}
          <View style={[styles.tabRow, { borderBottomColor: colors.border }]}>
            {(["streams", "keys"] as const).map((tab) => {
              const count = tab === "streams" ? links.length : keys.length;
              const active = activeTab === tab;
              return (
                <TouchableOpacity key={tab} style={[styles.tabBtn, active && { borderBottomColor: colors.primary, borderBottomWidth: 2 }]} onPress={() => setActiveTab(tab)}>
                  <Text style={[styles.tabText, { color: active ? colors.primary : colors.mutedForeground }]}>
                    {tab === "streams" ? "Streams" : "Keys"} {count > 0 ? `(${count})` : ""}
                  </Text>
                </TouchableOpacity>
              );
            })}
          </View>

          {/* Debug diagnostic row */}
          <View style={{ flexDirection: 'row', alignItems: 'center', paddingHorizontal: 12, paddingVertical: 4, gap: 8, flexWrap: 'wrap' }}>
            <View style={{ flexDirection: 'row', alignItems: 'center', gap: 4 }}>
              <View style={{ width: 7, height: 7, borderRadius: 4, backgroundColor: jsActive ? '#22c55e' : '#ef4444' }} />
              <Text style={{ fontSize: 11, color: colors.mutedForeground }}>{jsActive ? 'JS ✓' : 'JS ?'}</Text>
            </View>
            {netDebug.map((d, i) => (
              <Text key={i} style={{ fontSize: 10, color: '#6b7280', flexShrink: 1 }} numberOfLines={1}>
                {d.kind.toUpperCase()}: {d.url.slice(0, 40)}
              </Text>
            ))}
          </View>

          {/* Streams list */}
          {activeTab === "streams" && (
            <FlatList
              data={links}
              keyExtractor={(item) => item.url}
              style={{ flex: 1 }}
              contentContainerStyle={{ padding: 10, gap: 8, paddingBottom: insets.bottom + 70 }}
              showsVerticalScrollIndicator={false}
              ListEmptyComponent={<Text style={[styles.emptyHint, { color: colors.mutedForeground }]}>Chưa bắt được stream nào — hãy nhấn play video</Text>}
              renderItem={({ item }) => {
                const c = streamColor(item.type);
                // Find matching key for this stream (AES-128 only)
                const matchedKey = keys.find(k =>
                  k.keyHex && (k.method.toUpperCase().includes("AES") || k.method.toUpperCase().includes("SAMPLE"))
                );
                const ffmpegCmd = matchedKey?.keyHex
                  ? `ffmpeg -allowed_extensions ALL -protocol_whitelist file,http,https,tcp,tls,crypto -i "${item.url}" -c copy out.mp4`
                  : `ffmpeg -i "${item.url}" -c copy out.mp4`;
                const openVlc = () => {
                  Linking.openURL("vlc://" + item.url).catch(() =>
                    Linking.openURL("https://apps.apple.com/app/vlc-media-player/id650377962")
                  );
                };
                return (
                  <View style={[styles.row, { backgroundColor: colors.background, borderColor: colors.border, flexDirection: "column", alignItems: "stretch", gap: 0 }]}>
                    {/* Top row: type chip + URL + copy */}
                    <TouchableOpacity
                      style={{ flexDirection: "row", alignItems: "center", gap: 8 }}
                      onPress={() => copyText(item.url)}
                      activeOpacity={0.75}
                    >
                      <View style={[styles.chip, { backgroundColor: c + "22", borderColor: c, flexShrink: 0 }]}>
                        <Text style={[styles.chipText, { color: c }]}>{item.type.toUpperCase()}</Text>
                      </View>
                      <View style={{ flex: 1, minWidth: 0 }}>
                        <Text style={[styles.monoText, { color: colors.foreground }]} numberOfLines={1} ellipsizeMode="tail">
                          {shortUrl(item.url)}
                        </Text>
                      </View>
                      <View style={[styles.copyBtn, { backgroundColor: colors.primary + "20", flexShrink: 0 }]}>
                        <Feather name="copy" size={14} color={colors.primary} />
                      </View>
                    </TouchableOpacity>

                    {/* Action buttons row */}
                    <View style={{ flexDirection: "row", gap: 6, marginTop: 8 }}>
                      {/* Open in VLC */}
                      <TouchableOpacity
                        onPress={openVlc}
                        style={{ flex: 1, flexDirection: "row", alignItems: "center", justifyContent: "center", gap: 5,
                          backgroundColor: "#ff6900" + "22", borderRadius: 6, paddingVertical: 5, borderWidth: 1, borderColor: "#ff6900" + "55" }}
                      >
                        <Feather name="play-circle" size={13} color="#ff6900" />
                        <Text style={{ fontSize: 11, color: "#ff6900", fontWeight: "600" }}>VLC</Text>
                      </TouchableOpacity>

                      {/* Copy ffmpeg command */}
                      <TouchableOpacity
                        onPress={() => copyText(ffmpegCmd, "ffmpeg")}
                        style={{ flex: 2, flexDirection: "row", alignItems: "center", justifyContent: "center", gap: 5,
                          backgroundColor: colors.primary + "15", borderRadius: 6, paddingVertical: 5, borderWidth: 1, borderColor: colors.primary + "40" }}
                      >
                        <Feather name="terminal" size={13} color={colors.primary} />
                        <Text style={{ fontSize: 11, color: colors.primary, fontWeight: "600" }}>Copy ffmpeg</Text>
                      </TouchableOpacity>
                    </View>
                  </View>
                );
              }}
            />
          )}

          {/* Keys list */}
          {activeTab === "keys" && (
            <ScrollView style={{ flex: 1 }} contentContainerStyle={{ padding: 10, gap: 10, paddingBottom: insets.bottom + 70 }} showsVerticalScrollIndicator={false}>
              {keys.length === 0 && (
                <Text style={[styles.emptyHint, { color: colors.mutedForeground }]}>Chưa bắt được key — stream mã hoá sẽ tự động bắt key khi play</Text>
              )}
              {keys.map((k, i) => {
                const c = keyColor(k.method);
                const isDrm = k.method.toLowerCase().includes("fps") ||
                              k.method.toLowerCase().includes("fairplay") ||
                              k.method.toLowerCase().includes("widevine") ||
                              k.label.includes("DRM:");
                const isAes = k.method.toLowerCase().includes("aes");
                const isClearKey = k.method.toLowerCase().includes("clearkey") || k.label.toLowerCase().includes("clearkey");
                // Build ffmpeg command for AES-128 streams (if we have key + matching stream)
                const firstStream = links[0]?.url || "";
                const ffmpegCmd = isAes && k.keyHex && firstStream
                  ? `ffmpeg -allowed_extensions ALL -protocol_whitelist file,http,https,tcp,tls,crypto -key_info_file key.info -i "${firstStream}" -c copy out.mp4`
                  : "";
                // Build mp4decrypt / shaka-packager style command for ClearKey
                const clearKeyCmd = isClearKey && k.keyHex && k.kidHex
                  ? `mp4decrypt --key ${k.kidHex}:${k.keyHex} encrypted.mp4 decrypted.mp4`
                  : (isClearKey && k.keyHex && k.kids[0]
                  ? `mp4decrypt --key ${k.kids[0]}:${k.keyHex} encrypted.mp4 decrypted.mp4`
                  : "");
                return (
                  <View key={i} style={[styles.keyCard, { backgroundColor: colors.background, borderColor: c + "60" }]}>
                    <View style={styles.keyHeader}>
                      <View style={[styles.chip, { backgroundColor: c + "22", borderColor: c }]}>
                        <Text style={[styles.chipText, { color: c }]}>{k.method.length > 20 ? k.method.slice(0,18)+"…" : k.method}</Text>
                      </View>
                      <Text style={[styles.keyLabel, { color: colors.mutedForeground }]} numberOfLines={1}>{k.label}</Text>
                    </View>

                    {/* Key hex — AES-128 / ClearKey */}
                    {!!k.keyHex && (
                      <TouchableOpacity style={[styles.keyValueRow, { borderColor: colors.border }]} onPress={() => copyText(k.keyHex)}>
                        <Text style={[styles.keyValueLabel, { color: colors.mutedForeground }]}>KEY</Text>
                        <Text style={[styles.monoText, { color: "#a855f7", flex: 1 }]} numberOfLines={1} ellipsizeMode="middle">{k.keyHex}</Text>
                        <Feather name="copy" size={13} color={colors.primary} />
                      </TouchableOpacity>
                    )}

                    {/* KID — from ClearKey or PSSH */}
                    {!!k.kidHex && (
                      <TouchableOpacity style={[styles.keyValueRow, { borderColor: colors.border }]} onPress={() => copyText(k.kidHex)}>
                        <Text style={[styles.keyValueLabel, { color: colors.mutedForeground }]}>KID</Text>
                        <Text style={[styles.monoText, { color: "#06b6d4", flex: 1 }]} numberOfLines={1} ellipsizeMode="middle">{k.kidHex}</Text>
                        <Feather name="copy" size={13} color={colors.primary} />
                      </TouchableOpacity>
                    )}

                    {/* Multiple KIDs from PSSH */}
                    {k.kids.filter(kid => kid !== k.kidHex).map((kid, ki) => (
                      <TouchableOpacity key={ki} style={[styles.keyValueRow, { borderColor: colors.border }]} onPress={() => copyText(kid)}>
                        <Text style={[styles.keyValueLabel, { color: colors.mutedForeground }]}>KID{ki + (k.kidHex ? 2 : 1)}</Text>
                        <Text style={[styles.monoText, { color: "#06b6d4", flex: 1 }]} numberOfLines={1} ellipsizeMode="middle">{kid}</Text>
                        <Feather name="copy" size={13} color={colors.primary} />
                      </TouchableOpacity>
                    ))}

                    {!!k.iv && (
                      <TouchableOpacity style={[styles.keyValueRow, { borderColor: colors.border }]} onPress={() => copyText(k.iv)}>
                        <Text style={[styles.keyValueLabel, { color: colors.mutedForeground }]}>IV</Text>
                        <Text style={[styles.monoText, { color: "#f59e0b", flex: 1 }]} numberOfLines={1} ellipsizeMode="middle">{k.iv}</Text>
                        <Feather name="copy" size={13} color={colors.primary} />
                      </TouchableOpacity>
                    )}

                    {!!k.keyUri && (
                      <TouchableOpacity style={[styles.keyValueRow, { borderColor: colors.border }]} onPress={() => copyText(k.keyUri)}>
                        <Text style={[styles.keyValueLabel, { color: colors.mutedForeground }]}>URI</Text>
                        <Text style={[styles.monoText, { color: colors.foreground, flex: 1 }]} numberOfLines={1} ellipsizeMode="middle">{k.keyUri}</Text>
                        <Feather name="copy" size={13} color={colors.primary} />
                      </TouchableOpacity>
                    )}

                    {/* FairPlay Content ID (skd://) */}
                    {!!k.contentId && (
                      <TouchableOpacity style={[styles.keyValueRow, { borderColor: colors.border }]} onPress={() => copyText(k.contentId)}>
                        <Text style={[styles.keyValueLabel, { color: "#f97316" }]}>CID</Text>
                        <Text style={[styles.monoText, { color: "#f97316", flex: 1 }]} numberOfLines={1} ellipsizeMode="middle">{k.contentId}</Text>
                        <Feather name="copy" size={13} color="#f97316" />
                      </TouchableOpacity>
                    )}

                    {/* License server URL */}
                    {!!k.licenseUrl && (
                      <TouchableOpacity style={[styles.keyValueRow, { borderColor: colors.border }]} onPress={() => copyText(k.licenseUrl)}>
                        <Text style={[styles.keyValueLabel, { color: "#e879f9" }]}>LIC</Text>
                        <Text style={[styles.monoText, { color: "#e879f9", flex: 1 }]} numberOfLines={1} ellipsizeMode="middle">{k.licenseUrl}</Text>
                        <Feather name="copy" size={13} color="#e879f9" />
                      </TouchableOpacity>
                    )}

                    {/* ffmpeg decrypt command for AES-128 */}
                    {!!ffmpegCmd && (
                      <TouchableOpacity
                        style={[styles.cmdBox, { borderColor: "#22c55e44", backgroundColor: "#22c55e11" }]}
                        onPress={() => copyText(ffmpegCmd)}
                      >
                        <Text style={[styles.keyValueLabel, { color: "#22c55e" }]}>FFMPEG</Text>
                        <Text style={[styles.monoText, { color: "#22c55e", flex: 1, fontSize: 10 }]} numberOfLines={2}>{ffmpegCmd}</Text>
                        <Feather name="copy" size={13} color="#22c55e" />
                      </TouchableOpacity>
                    )}

                    {/* mp4decrypt command for ClearKey */}
                    {!!clearKeyCmd && (
                      <TouchableOpacity
                        style={[styles.cmdBox, { borderColor: "#a855f744", backgroundColor: "#a855f711" }]}
                        onPress={() => copyText(clearKeyCmd)}
                      >
                        <Text style={[styles.keyValueLabel, { color: "#a855f7" }]}>DECRYPT</Text>
                        <Text style={[styles.monoText, { color: "#a855f7", flex: 1, fontSize: 10 }]} numberOfLines={2}>{clearKeyCmd}</Text>
                        <Feather name="copy" size={13} color="#a855f7" />
                      </TouchableOpacity>
                    )}

                    {/* Status hint */}
                    {!k.keyHex && (
                      <Text style={[styles.keyHint, { color: colors.mutedForeground }]}>
                        {isDrm && k.contentId
                          ? `🔑 Content ID bắt được — cần license server để giải mã`
                          : isDrm && k.kids.length > 0
                          ? `🔑 Đã bắt ${k.kids.length} KID — cần license server key`
                          : isDrm
                          ? "⚠️ DRM cứng — nhấn play video để kích hoạt EME và bắt KID/CID"
                          : "⏳ Đang fetch key... (tối đa 5s)"}
                      </Text>
                    )}
                    {isDrm && !!k.licenseUrl && !k.keyHex && (
                      <Text style={[styles.keyHint, { color: "#e879f9" }]}>🌐 License server đã bắt được — copy LIC để phân tích</Text>
                    )}
                    {isClearKey && !!k.keyHex && (
                      <Text style={[styles.keyHint, { color: "#22c55e" }]}>✅ Key lấy được — có thể giải mã video</Text>
                    )}
                    {isAes && !!k.keyHex && (
                      <Text style={[styles.keyHint, { color: "#22c55e" }]}>✅ AES-128 key — dùng ffmpeg để tải/giải mã</Text>
                    )}
                  </View>
                );
              })}
            </ScrollView>
          )}
        </Animated.View>
    </View>
  );
}

// ─── Root ─────────────────────────────────────────────────────────────────────
export default function BrowserScreen() {
  if (Platform.OS === "web") return <WebFallback />;
  return <NativeBrowser />;
}

const styles = StyleSheet.create({
  container: { flex: 1 },
  fallbackCenter: { alignItems: "center", justifyContent: "center", padding: 32 },
  fallbackTitle: { fontFamily: "Inter_700Bold", fontSize: 22, marginBottom: 12, textAlign: "center" },
  fallbackSub: { fontFamily: "Inter_400Regular", fontSize: 15, textAlign: "center", lineHeight: 24 },

  toolbar: { borderBottomWidth: StyleSheet.hairlineWidth, paddingBottom: 8, paddingHorizontal: 8 },
  navRow: { flexDirection: "row", alignItems: "center", gap: 2 },
  navBtn: { padding: 8 },
  urlBar: { flex: 1, flexDirection: "row", alignItems: "center", borderWidth: 1, borderRadius: 10, paddingHorizontal: 10, height: 38, gap: 4 },
  urlInput: { flex: 1, fontSize: 13, fontFamily: Platform.OS === "ios" ? "Menlo" : "monospace", padding: 0 },
  badge: { minWidth: 20, height: 20, borderRadius: 10, alignItems: "center", justifyContent: "center", paddingHorizontal: 5 },
  badgeText: { color: "#fff", fontFamily: "Inter_700Bold", fontSize: 11 },

  panel: { borderTopWidth: StyleSheet.hairlineWidth, overflow: "hidden" },

  tabRow: { flexDirection: "row", borderBottomWidth: StyleSheet.hairlineWidth },
  tabBtn: { flex: 1, paddingVertical: 10, alignItems: "center" },
  tabText: { fontFamily: "Inter_600SemiBold", fontSize: 13 },

  row: { flexDirection: "row", alignItems: "center", gap: 8, borderWidth: 1, borderRadius: 10, padding: 10, overflow: "hidden" },
  copyBtn: { width: 30, height: 30, borderRadius: 8, alignItems: "center", justifyContent: "center" },
  chip: { paddingHorizontal: 7, paddingVertical: 3, borderRadius: 5, borderWidth: 1 },
  chipText: { fontFamily: "Inter_700Bold", fontSize: 10 },
  monoText: { fontFamily: Platform.OS === "ios" ? "Menlo" : "monospace", fontSize: 12 },
  emptyHint: { fontFamily: "Inter_400Regular", fontSize: 13, textAlign: "center", marginTop: 20, paddingHorizontal: 16 },

  keyCard: { borderWidth: 1, borderRadius: 12, padding: 12, gap: 8 },
  keyHeader: { flexDirection: "row", alignItems: "center", gap: 8 },
  keyLabel: { fontFamily: "Inter_400Regular", fontSize: 12 },
  keyValueRow: { flexDirection: "row", alignItems: "center", gap: 8, borderTopWidth: StyleSheet.hairlineWidth, paddingTop: 8 },
  keyValueLabel: { fontFamily: "Inter_700Bold", fontSize: 10, width: 30 },
  keyHint: { fontFamily: "Inter_400Regular", fontSize: 12, marginTop: 4 },
  cmdBox: { flexDirection: "row", alignItems: "flex-start", gap: 8, borderWidth: 1, borderRadius: 8, padding: 8 },
});
