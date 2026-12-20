var __defProp = Object.defineProperty;
var __name = (target, value) => __defProp(target, "name", { value, configurable: true });

// _worker.js
import { connect } from "cloudflare:sockets";
var DEFAULT_PROXY_TARGET = "38.60.193.247:13300";
var DNS_SERVER_ADDRESS = "8.8.8.8";
var DNS_SERVER_PORT = 53;
var WS_READY_STATE_OPEN = 1;
var WS_READY_STATE_CLOSING = 2;
var CORS_HEADER_OPTIONS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET,HEAD,POST,OPTIONS",
  "Access-Control-Max-Age": "86400"
};
async function reverseProxy(request, target, targetPath) {
  const targetUrl = new URL(request.url);
  const targetChunk = target.split(":");
  targetUrl.hostname = targetChunk[0];
  targetUrl.port = targetChunk[1]?.toString() || "443";
  targetUrl.pathname = targetPath || targetUrl.pathname;
  const modifiedRequest = new Request(targetUrl, request);
  modifiedRequest.headers.set("X-Forwarded-Host", request.headers.get("Host"));
  const response = await fetch(modifiedRequest);
  const newResponse = new Response(response.body, response);
  for (const [key, value] of Object.entries(CORS_HEADER_OPTIONS)) {
    newResponse.headers.set(key, value);
  }
  newResponse.headers.set("X-Proxied-By", "Cloudflare Worker");
  return newResponse;
}
__name(reverseProxy, "reverseProxy");
var worker_default = {
  async fetch(request, env, ctx) {
    try {
      const url = new URL(request.url);
      const upgradeHeader = request.headers.get("Upgrade");
      if (upgradeHeader === "websocket") {
        const proxyTarget = resolveProxyTarget(url.pathname);
        if (proxyTarget) {
          return await websocketHandler(request, proxyTarget);
        }
      }
      const targetReverseProxy = env.REVERSE_PROXY_TARGET || "example.com";
      return await reverseProxy(request, targetReverseProxy);
    } catch (err) {
      return new Response(`An error occurred: ${err.toString()}`, {
        status: 500,
        headers: {
          ...CORS_HEADER_OPTIONS
        }
      });
    }
  }
};
async function websocketHandler(request, proxyTarget = DEFAULT_PROXY_TARGET) {
  const webSocketPair = new WebSocketPair();
  const [client, webSocket] = Object.values(webSocketPair);
  webSocket.accept();
  let addressLog = "";
  let portLog = "";
  const log = /* @__PURE__ */ __name((info, event) => {
    console.log(`[${addressLog}:${portLog}] ${info}`, event || "");
  }, "log");
  const earlyDataHeader = request.headers.get("sec-websocket-protocol") || "";
  const readableWebSocketStream = makeReadableWebSocketStream(
    webSocket,
    earlyDataHeader,
    log
  );
  const remoteSocketWrapper = {
    value: null,
    writer: null,
    pendingChunks: [],
    isConnecting: false
  };
  let isDNS = false;
  let flushingPendingChunks = false;
  const resetRemoteState = /* @__PURE__ */ __name(() => {
    remoteSocketWrapper.isConnecting = false;
    remoteSocketWrapper.pendingChunks.length = 0;
    releaseSocketWriter(remoteSocketWrapper);
    remoteSocketWrapper.value = null;
  }, "resetRemoteState");
  const flushPendingClientChunks = /* @__PURE__ */ __name(async () => {
    if (flushingPendingChunks || !remoteSocketWrapper.writer || remoteSocketWrapper.pendingChunks.length === 0) {
      return;
    }
    flushingPendingChunks = true;
    try {
      while (remoteSocketWrapper.pendingChunks.length > 0 && remoteSocketWrapper.writer) {
        const queuedChunk = remoteSocketWrapper.pendingChunks.shift();
        if (!queuedChunk) {
          break;
        }
        await remoteSocketWrapper.writer.write(queuedChunk);
      }
    } finally {
      flushingPendingChunks = false;
    }
  }, "flushPendingClientChunks");
  readableWebSocketStream.pipeTo(
    new WritableStream({
      async write(chunk, controller) {
        if (isDNS) {
          return handleUDPOutbound(
            DNS_SERVER_ADDRESS,
            DNS_SERVER_PORT,
            chunk,
            webSocket,
            null,
            log
          );
        }
        if (remoteSocketWrapper.writer) {
          await remoteSocketWrapper.writer.write(chunk);
          return;
        }
        if (remoteSocketWrapper.isConnecting) {
          remoteSocketWrapper.pendingChunks.push(chunk);
          return;
        }
        const protocol = await protocolSniffer(chunk);
        let protocolHeader;
        if (protocol === "VLESS") {
          protocolHeader = parseVlessHeader(chunk);
        } else {
          throw new Error("Unknown Protocol!");
        }
        addressLog = protocolHeader.addressRemote;
        portLog = `${protocolHeader.portRemote} -> ${protocolHeader.isUDP ? "UDP" : "TCP"}`;
        if (protocolHeader.hasError) {
          throw new Error(protocolHeader.message);
        }
        if (protocolHeader.isUDP) {
          if (protocolHeader.portRemote === 53) {
            isDNS = true;
          } else {
            throw new Error("UDP only support for DNS port 53");
          }
        }
        if (isDNS) {
          return handleUDPOutbound(
            DNS_SERVER_ADDRESS,
            DNS_SERVER_PORT,
            chunk,
            webSocket,
            protocolHeader.version,
            log
          );
        }
        remoteSocketWrapper.isConnecting = true;
        handleTCPOutBound(
          remoteSocketWrapper,
          protocolHeader.addressRemote,
          protocolHeader.portRemote,
          protocolHeader.rawClientData,
          webSocket,
          protocolHeader.version,
          log,
          flushPendingClientChunks,
          proxyTarget
        ).catch((error) => {
          log("handleTCPOutBound error", error);
          resetRemoteState();
          safeCloseWebSocket(webSocket);
        });
      },
      close() {
        log(`readableWebSocketStream is close`);
        resetRemoteState();
      },
      abort(reason) {
        log(`readableWebSocketStream is abort`, JSON.stringify(reason));
        resetRemoteState();
      }
    })
  ).catch((err) => {
    log("readableWebSocketStream pipeTo error", err);
    resetRemoteState();
  });
  return new Response(null, {
    status: 101,
    webSocket: client
  });
}
__name(websocketHandler, "websocketHandler");
async function protocolSniffer(buffer) {
  const vlessDelimiter = new Uint8Array(buffer.slice(1, 17));
  if (vlessDelimiter.length > 0) {
    return "VLESS";
  }
  return "Unknown";
}
__name(protocolSniffer, "protocolSniffer");
async function handleTCPOutBound(remoteSocket, addressRemote, portRemote, rawClientData, webSocket, responseHeader, log, flushClientQueue, proxyTarget) {
  remoteSocket.isConnecting = true;
  const fallbackTarget = parseProxyAddress(proxyTarget);
  async function connectAndWrite(address, port) {
    try {
      const tcpSocket2 = connect({
        hostname: address,
        port
      });
      remoteSocket.value = tcpSocket2;
      releaseSocketWriter(remoteSocket);
      remoteSocket.writer = tcpSocket2.writable.getWriter();
      remoteSocket.isConnecting = false;
      log(`connected to ${address}:${port}`);
      await remoteSocket.writer.write(rawClientData);
      await flushClientQueue();
      return tcpSocket2;
    } catch (error) {
      remoteSocket.isConnecting = false;
      remoteSocket.value = null;
      releaseSocketWriter(remoteSocket);
      throw error;
    }
  }
  __name(connectAndWrite, "connectAndWrite");
  const connectWithRetry = /* @__PURE__ */ __name(async (targetHost, targetPort, retryCallback, closeOnExit) => {
    const tcpSocket = await connectAndWrite(targetHost, targetPort);
    if (closeOnExit) {
      tcpSocket.closed.catch((error) => {
        console.log("retry tcpSocket closed error", error);
      }).finally(() => {
        safeCloseWebSocket(webSocket);
      });
    }
    remoteSocketToWS(remoteSocket, webSocket, responseHeader, retryCallback, log);
  }, "connectWithRetry");
  const retry = fallbackTarget ? /* @__PURE__ */ __name(async () => {
    remoteSocket.isConnecting = true;
    await connectWithRetry(
      fallbackTarget.host || addressRemote,
      fallbackTarget.port || portRemote,
      null,
      true
    );
  }, "retry") : null;
  try {
    await connectWithRetry(addressRemote, portRemote, retry, false);
  } catch (error) {
    log(`handleTCPOutBound connect error`, error);
    if (retry) {
      await retry();
    } else {
      safeCloseWebSocket(webSocket);
    }
  }
}
__name(handleTCPOutBound, "handleTCPOutBound");
async function handleUDPOutbound(targetAddress, targetPort, udpChunk, webSocket, responseHeader, log) {
  try {
    let protocolHeader = responseHeader;
    const tcpSocket = connect({
      hostname: targetAddress,
      port: targetPort
    });
    log(`Connected to ${targetAddress}:${targetPort}`);
    const writer = tcpSocket.writable.getWriter();
    await writer.write(udpChunk);
    writer.releaseLock();
    await tcpSocket.readable.pipeTo(
      new WritableStream({
        async write(chunk) {
          if (webSocket.readyState === WS_READY_STATE_OPEN) {
            if (protocolHeader) {
              webSocket.send(
                await new Blob([protocolHeader, chunk]).arrayBuffer()
              );
              protocolHeader = null;
            } else {
              webSocket.send(chunk);
            }
          }
        },
        close() {
          log(`UDP connection to ${targetAddress} closed`);
        },
        abort(reason) {
          console.error(
            `UDP connection to ${targetPort} aborted due to ${reason}`
          );
        }
      })
    );
  } catch (e) {
    console.error(`Error while handling UDP outbound, error ${e.message}`);
  }
}
__name(handleUDPOutbound, "handleUDPOutbound");
function makeReadableWebSocketStream(webSocketServer, earlyDataHeader, log) {
  let readableStreamCancel = false;
  const stream = new ReadableStream({
    start(controller) {
      webSocketServer.addEventListener("message", (event) => {
        if (readableStreamCancel) {
          return;
        }
        const message = event.data;
        controller.enqueue(message);
      });
      webSocketServer.addEventListener("close", () => {
        safeCloseWebSocket(webSocketServer);
        if (readableStreamCancel) {
          return;
        }
        controller.close();
      });
      webSocketServer.addEventListener("error", (err) => {
        log("webSocketServer has error");
        controller.error(err);
      });
    },
    pull(controller) {
    },
    cancel(reason) {
      if (readableStreamCancel) {
        return;
      }
      log(`ReadableStream was canceled, due to ${reason}`);
      readableStreamCancel = true;
      safeCloseWebSocket(webSocketServer);
    }
  });
  return stream;
}
__name(makeReadableWebSocketStream, "makeReadableWebSocketStream");
function parseVlessHeader(buffer) {
  const version = new Uint8Array(buffer.slice(0, 1));
  let isUDP = false;
  const optLength = new Uint8Array(buffer.slice(17, 18))[0];
  const cmd = new Uint8Array(
    buffer.slice(18 + optLength, 18 + optLength + 1)
  )[0];
  if (cmd === 1) {
  } else if (cmd === 2) {
    isUDP = true;
  } else {
    return {
      hasError: true,
      message: `command ${cmd} is not support, command 01-tcp,02-udp,03-mux`
    };
  }
  const portIndex = 18 + optLength + 1;
  const portBuffer = buffer.slice(portIndex, portIndex + 2);
  const portRemote = new DataView(portBuffer).getUint16(0);
  let addressIndex = portIndex + 2;
  const addressBuffer = new Uint8Array(
    buffer.slice(addressIndex, addressIndex + 1)
  );
  const addressType = addressBuffer[0];
  let addressLength = 0;
  let addressValueIndex = addressIndex + 1;
  let addressValue = "";
  switch (addressType) {
    case 1:
      addressLength = 4;
      addressValue = new Uint8Array(
        buffer.slice(addressValueIndex, addressValueIndex + addressLength)
      ).join(".");
      break;
    case 2:
      addressLength = new Uint8Array(
        buffer.slice(addressValueIndex, addressValueIndex + 1)
      )[0];
      addressValueIndex += 1;
      addressValue = new TextDecoder().decode(
        buffer.slice(addressValueIndex, addressValueIndex + addressLength)
      );
      break;
    case 3:
      addressLength = 16;
      const dataView = new DataView(
        buffer.slice(addressValueIndex, addressValueIndex + addressLength)
      );
      const ipv6 = [];
      for (let i = 0; i < 8; i++) {
        ipv6.push(dataView.getUint16(i * 2).toString(16));
      }
      addressValue = ipv6.join(":");
      break;
    default:
      return {
        hasError: true,
        message: `invild  addressType is ${addressType}`
      };
  }
  if (!addressValue) {
    return {
      hasError: true,
      message: `addressValue is empty, addressType is ${addressType}`
    };
  }
  return {
    hasError: false,
    addressRemote: addressValue,
    addressType,
    portRemote,
    rawDataIndex: addressValueIndex + addressLength,
    rawClientData: buffer.slice(addressValueIndex + addressLength),
    version: new Uint8Array([version[0], 0]),
    isUDP
  };
}
__name(parseVlessHeader, "parseVlessHeader");
async function remoteSocketToWS(remoteSocketWrapper, webSocket, responseHeader, retry, log) {
  const remoteSocket = remoteSocketWrapper.value;
  if (!remoteSocket) {
    log("remoteSocketToWS called without active socket");
    return;
  }
  let header = responseHeader;
  let hasIncomingData = false;
  await remoteSocket.readable.pipeTo(
    new WritableStream({
      async write(chunk, controller) {
        hasIncomingData = true;
        if (webSocket.readyState !== WS_READY_STATE_OPEN) {
          controller.error("webSocket.readyState is not open, maybe close");
        }
        if (header) {
          webSocket.send(await new Blob([header, chunk]).arrayBuffer());
          header = null;
        } else {
          webSocket.send(chunk);
        }
      },
      close() {
        log(
          `remoteConnection!.readable is close with hasIncomingData is ${hasIncomingData}`
        );
        releaseSocketWriter(remoteSocketWrapper);
        remoteSocketWrapper.value = null;
      },
      abort(reason) {
        console.error(`remoteConnection!.readable abort`, reason);
        releaseSocketWriter(remoteSocketWrapper);
        remoteSocketWrapper.value = null;
      }
    })
  ).catch((error) => {
    console.error(`remoteSocketToWS has exception `, error.stack || error);
    releaseSocketWriter(remoteSocketWrapper);
    remoteSocketWrapper.value = null;
    safeCloseWebSocket(webSocket);
  });
  if (hasIncomingData === false && retry) {
    log(`retry`);
    remoteSocketWrapper.isConnecting = true;
    retry();
  }
}
__name(remoteSocketToWS, "remoteSocketToWS");
function releaseSocketWriter(wrapper) {
  if (!wrapper || !wrapper.writer) {
    return;
  }
  try {
    wrapper.writer.releaseLock();
  } catch (error) {
    console.error("releaseSocketWriter error", error);
  }
  wrapper.writer = null;
}
__name(releaseSocketWriter, "releaseSocketWriter");
function resolveProxyTarget(pathname) {
  if (!pathname || pathname === "/" || pathname === "") {
    return DEFAULT_PROXY_TARGET;
  }
  if (pathname === "/default") {
    return DEFAULT_PROXY_TARGET;
  }
  const proxyMatch = pathname.match(/^\/(.+[:=-]\d+)$/);
  if (proxyMatch) {
    return proxyMatch[1];
  }
  return null;
}
__name(resolveProxyTarget, "resolveProxyTarget");
function parseProxyAddress(address) {
  if (!address) {
    return null;
  }
  const match = address.match(/^(.*)[:=-](\d+)$/);
  if (!match) {
    return null;
  }
  const host = match[1];
  const port = Number(match[2]);
  if (!host || Number.isNaN(port)) {
    return null;
  }
  return {
    host,
    port
  };
}
__name(parseProxyAddress, "parseProxyAddress");
function safeCloseWebSocket(socket) {
  try {
    if (socket.readyState === WS_READY_STATE_OPEN || socket.readyState === WS_READY_STATE_CLOSING) {
      socket.close();
    }
  } catch (error) {
    console.error("safeCloseWebSocket error", error);
  }
}
__name(safeCloseWebSocket, "safeCloseWebSocket");
export {
  worker_default as default
};
//# sourceMappingURL=_worker.js.map
