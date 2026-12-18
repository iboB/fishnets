// Copyright (c) Borislav Stanimirov
// SPDX-License-Identifier: MIT
//
#include <xeq/context.hpp>
#include <fishnets/WsServerHandler.hpp>
#include <fishnets/WsServe.hpp>
#include <fishnets/WsConnectionHandler.hpp>
#include <fishnets/util/WsSessionHandler.hpp>
#include <fishnets/util/WsSimpleServerHandler.hpp>
#include <fishnets/WebSocket.hpp>

#include <iostream>
#include <thread>

class EchoServerSession final : public fishnets::WsConnectionHandler, public fishnets::WsKeepAliveSessionHandler {
    void onConnected(fishnets::WebSocketPtr ws, std::string_view target) override {
        wsAttach(std::move(ws));
        auto ep = wsGetEndpointInfo();
        std::cout << "New session from to '" << target << "' from " << ep.address << ':' << ep.port << '\n';
        wsReceive();
    }

    void wsReceivedBinary(std::span<std::byte> binary, bool) override {
        std::cout << "Received binary with size " << binary.size() << '\n';
        std::cout << "Ignoring\n";
        wsReceive();
    }

    void wsReceivedText(std::span<char> text, bool) override {
        std::string_view str(text.data(), text.size());
        std::cout << "Received text " << str << '\n';
        if (m_send.empty()) {
            std::cout << "Sending back\n";
            m_send = str;
            wsSend(m_send);
        }
        else {
            std::cout << "Previous send is not complete. Ignoring\n";
        }
        wsReceive();
    }

    void wsCompletedSend() override {
        std::cout << "Completed send. Ready for more\n";
        m_send.clear();
    }

    std::string m_send;
};

#include "ServerCertificate.inl"

int main() {
    xeq::context ctx;

    wsServe(
        ctx,
        {fishnets::IPv4, 7654},
        std::make_shared<fishnets::WsSimpleServerHandler>([](fishnets::WsServerConnectionPtr c) {
            c->accept(std::make_shared<EchoServerSession>());
        })
    );

    ctx.run();
    return 0;
}
