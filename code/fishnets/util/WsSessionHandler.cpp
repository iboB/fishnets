// Copyright (c) Borislav Stanimirov
// SPDX-License-Identifier: MIT
//
#include "WsSessionHandler.hpp"
#include "../EndpointInfo.hpp"
#include "../WebSocket.hpp"
#include <xeq/executor.hpp>
#include <cstdio>
#include <stdexcept>

namespace fishnets {

WsSessionHandler::WsSessionHandler(WebSocketPtr ws) : m_ws(std::move(ws)) {
    if (m_ws) {
        m_executor = m_ws->executor();
    }
}

WsSessionHandler::WsSessionHandler() : WsSessionHandler(nullptr) {}

WsSessionHandler::~WsSessionHandler() = default;

void WsSessionHandler::wsAttach(WebSocketPtr ws) {
    if (m_ws) {
        throw std::runtime_error("WebSocket already attached");
    }
    m_ws = std::move(ws);

    assert(!m_executor); // should be set iff m_ws is set
    m_executor = m_ws->executor();
}

WebSocketPtr WsSessionHandler::wsDetach() {
    if (wsHasIoOpsInProgress()) {
        throw std::runtime_error("Cannot detach WebSocket with active io operations");
    }

    m_executor = {};
    return std::move(m_ws);
}

bool WsSessionHandler::wsHasIoOpsInProgress() const {
    return m_closeStatus.send == CloseStatus::active
        || m_closeStatus.recv == CloseStatus::active
        || m_closeStatus.close == CloseStatus::active;
}

void WsSessionHandler::postWsIoTask(Task task) {
    m_executor->post([pl = wsKeepAlive(), task = std::move(task)]() {
        task();
    });
}

bool WsSessionHandler::wsIsOpen() const {
    return m_ws && m_ws->connected();
}

void WsSessionHandler::tryCallWsClosed() {
    if (m_closeStatus.open()) return; // not closed yet

    // check for active async ops
    if (m_closeStatus.send == CloseStatus::active) return;
    if (m_closeStatus.recv == CloseStatus::active) return;
    if (m_closeStatus.close == CloseStatus::active) return;

    // no active async ops
    m_ws.reset();
    wsClosed(std::move(*m_closeStatus.reason));
}

bool WsSessionHandler::wsClose() {
    if (!m_closeStatus.open()) return false; // close pending
    if (m_closeStatus.close != CloseStatus::none) return false; // ignore multi close

    m_autoReceive = false;

    m_closeStatus.close = CloseStatus::active;
    m_ws->close([this, pl = wsKeepAlive()](WebSocket::Result<void> res) {
        m_closeStatus.close = CloseStatus::closed;
        if (m_closeStatus.open()) {
            // this is the first close, so we set the reason
            if (res) {
                m_closeStatus.reason = "user closed";
            }
            else {
                m_closeStatus.reason = "closed with error: " + res.error();
            }
        }
        tryCallWsClosed();
    });
    return true;
}

void WsSessionHandler::wsReceive(ByteSpan buf) {
    if (!m_closeStatus.open()) return; // close pending
    if (m_closeStatus.recv != CloseStatus::none) {
        throw std::runtime_error("wsReceive called twice");
    }
    m_closeStatus.recv = CloseStatus::active;
    m_ws->recv(buf, [this, buf, pl = wsKeepAlive()](WebSocket::Result<WebSocket::Packet> res) {
        if (res) {
            m_closeStatus.recv = CloseStatus::none; // can receive again

            if (res->text) {
                static_assert(sizeof(char) == sizeof(*res->data.data()));
                std::span<char> text{reinterpret_cast<char*>(res->data.data()), res->data.size()};
                wsReceivedText(text, res->complete);
            }
            else {
                wsReceivedBinary(res->data, res->complete);
            }

            if (m_autoReceive) {
                wsReceive(buf);
            }
        }
        else {
            m_closeStatus.recv = CloseStatus::closed;
            if (m_closeStatus.open()) {
                m_closeStatus.reason = "receive error: " + res.error();
            }
        }
        tryCallWsClosed();
    });
}

RecvBuffer& WsSessionHandler::wsRecvBuffer() {
    return m_ws->recvBuffer;
}

void WsSessionHandler::doSend(ConstByteSpan data, bool complete, bool text) {
    if (!m_closeStatus.open()) return; // close pending
    if (m_closeStatus.send != CloseStatus::none) {
        throw std::runtime_error("wsSend called twice");
    }
    m_closeStatus.send = CloseStatus::active;
    m_ws->send({data, complete, text}, [this, pl = wsKeepAlive()](WebSocket::Result<void> res) {
        if (res) {
            m_closeStatus.send = CloseStatus::none;
            wsCompletedSend();
        }
        else {
            m_closeStatus.send = CloseStatus::closed;
            if (m_closeStatus.open()) {
                m_closeStatus.reason = "send error: " + res.error();
            }
        }
        tryCallWsClosed();
    });
}

void WsSessionHandler::wsSend(std::span<const std::byte> binary, bool complete) {
    doSend(binary, complete, false);

}
void WsSessionHandler::wsSend(std::string_view text, bool complete) {
    doSend(as_bytes(std::span(text)), complete, true);
}

EndpointInfo WsSessionHandler::wsGetEndpointInfo() const {
    return m_ws->getEndpointInfo();
}

void WsSessionHandler::wsSetOptions(const WebSocketOptions& options) {
    m_ws->setOptions(options);
}

// default implementations
void WsSessionHandler::wsClosed(std::string msg) {
    printf("WebSocket disconnected: %s\n", msg.c_str());
}
void WsSessionHandler::wsReceivedBinary(std::span<std::byte>, bool) {}
void WsSessionHandler::wsReceivedText(std::span<char>, bool) {}
void WsSessionHandler::wsCompletedSend() {}

std::shared_ptr<void> WsKeepAliveSessionHandler::wsKeepAlive() {
    return shared_from_this();
}

} // namespace fishnets
