/* @@@LICENSE
*
* Copyright (c) 2026 Herman van Hazendonk <github.com@herrie.org>
*
* Licensed under the Apache License, Version 2.0 (the "License");
* you may not use this file except in compliance with the License.
* You may obtain a copy of the License at
*
* http://www.apache.org/licenses/LICENSE-2.0
*
* Unless required by applicable law or agreed to in writing, software
* distributed under the License is distributed on an "AS IS" BASIS,
* WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
* See the License for the specific language governing permissions and
* limitations under the License.
*
* LICENSE@@@ */

/**
 * PmSockGetFD(): the file descriptor of a channel.
 *
 *   - none (-1) before connection establishment creates the socket
 *   - the user's fd after PmSockSetConnectedFD()
 *   - the connected TCP socket after PmSockConnectPlain(), and after
 *     the legacy PmNewIoChannel()/PmSocketConnect() that mojomail
 *     uses: its peer is the listener, and SO_KEEPALIVE can be set on
 *     it (the reason the function exists)
 *   - none again once the channel is closed
 *
 * g_io_channel_unix_get_fd() cannot be used for this: a
 * PmSockIOChannel is not a GLib unix channel.
 */
#include <stdbool.h>
#include <stdint.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <sys/types.h>
#include <unistd.h>

#include <glib.h>

#include "palmsocket.h"

#include "test_common.h"

typedef struct {
    GMainLoop*  loop;
    bool        done;
    PslError    err;        ///< PmSockConnectPlain result
    bool        gerrSet;    ///< PmSocketConnect result
} ConnRun;

static void
on_connected(PmSockIOChannel* const ch, void* const userData,
             PslError const errorCode)
{
    (void)ch;
    ConnRun* const run = (ConnRun*)userData;
    run->err = errorCode;
    run->done = true;
    g_main_loop_quit(run->loop);
}

static gboolean
on_legacy_connected(GIOChannel* const ch, gpointer const userData,
                    const GError* const error)
{
    (void)ch;
    ConnRun* const run = (ConnRun*)userData;
    run->gerrSet = (error != NULL);
    run->done = true;
    g_main_loop_quit(run->loop);
    return true;
}

/** Listener on 127.0.0.1, ephemeral port; returns the fd, or -1 */
static int
make_listener(int* const port)
{
    int const fd = socket(AF_INET, SOCK_STREAM, 0);
    TCHECK(fd >= 0);
    if (fd < 0) {
        return -1;
    }
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    socklen_t saLen = sizeof(sa);
    bool const ok = 0 == bind(fd, (struct sockaddr*)&sa, sizeof(sa)) &&
                    0 == listen(fd, 1) &&
                    0 == getsockname(fd, (struct sockaddr*)&sa, &saLen);
    TCHECK(ok);
    if (!ok) {
        (void)close(fd);
        return -1;
    }
    *port = ntohs(sa.sin_port);
    return fd;
}

/**
 * Checks that @fd is a TCP socket connected to 127.0.0.1:@port and
 * that keepalive can be switched on through it.
 */
static void
check_connected_socket(const char* const what, int const fd, int const port)
{
    TCHECK_MSG(fd >= 0, "%s: no fd after connecting: %d", what, fd);
    if (fd < 0) {
        return;
    }

    struct sockaddr_in peer;
    socklen_t peerLen = sizeof(peer);
    memset(&peer, 0, sizeof(peer));
    TCHECK_MSG(0 == getpeername(fd, (struct sockaddr*)&peer, &peerLen),
               "%s: fd %d is not a connected socket", what, fd);
    TCHECK_MSG(AF_INET == peer.sin_family &&
               port == ntohs(peer.sin_port) &&
               htonl(INADDR_LOOPBACK) == peer.sin_addr.s_addr,
               "%s: fd %d is connected to the wrong peer (port %d)",
               what, fd, (int)ntohs(peer.sin_port));

    int on = 1;
    TCHECK(0 == setsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &on, sizeof(on)));
    int val = 0;
    socklen_t valLen = sizeof(val);
    TCHECK(0 == getsockopt(fd, SOL_SOCKET, SO_KEEPALIVE, &val, &valLen));
    TCHECK_MSG(1 == val, "%s: SO_KEEPALIVE did not stick", what);
}

static void
check_closed(const char* const what, PmSockIOChannel* const ch)
{
    TCHECK(G_IO_STATUS_NORMAL ==
           g_io_channel_shutdown((GIOChannel*)ch, false, NULL));
    TCHECK(PmSockIsClosed(ch));
    TCHECK_MSG(-1 == PmSockGetFD(ch), "%s: fd after close: %d",
               what, PmSockGetFD(ch));
}

/** A channel whose socket does not exist yet has no fd */
static void
case_new_channel(PmSockThreadContext* const threadCtx)
{
    PmSockIOChannel* ch = NULL;
    TCHECK(0 == PmSockCreateChannel(threadCtx, 0, "t_fd_new", &ch));
    if (!ch) {
        return;
    }
    TCHECK(-1 == PmSockGetFD(ch));
    TCHECK(0 == PmSockSetConnectAddress(ch, AF_INET, "127.0.0.1", 9));
    TCHECK(-1 == PmSockGetFD(ch));
    g_io_channel_unref((GIOChannel*)ch);
}

/** A user-provided fd is returned as is */
static void
case_connected_fd(PmSockThreadContext* const threadCtx)
{
    int fds[2];
    TCHECK(0 == socketpair(AF_UNIX, SOCK_STREAM, 0, fds));

    PmSockIOChannel* ch = NULL;
    TCHECK(0 == PmSockCreateChannel(threadCtx, 0, "t_fd_user", &ch));
    if (!ch) {
        return;
    }
    TCHECK(0 == PmSockSetConnectedFD(ch, fds[0], 0));
    TCHECK_MSG(fds[0] == PmSockGetFD(ch), "user fd %d, got %d",
               fds[0], PmSockGetFD(ch));

    check_closed("user fd", ch);   ///< closes fds[0]
    g_io_channel_unref((GIOChannel*)ch);
    (void)close(fds[1]);
}

/** PmSockConnectPlain() over TCP */
static void
case_connect_plain(PmSockThreadContext* const threadCtx,
                   GMainContext* const mctx)
{
    int port = 0;
    int const listenFd = make_listener(&port);
    if (listenFd < 0) {
        return;
    }

    ConnRun run;
    memset(&run, 0, sizeof(run));
    run.loop = g_main_loop_new(mctx, false);

    PmSockIOChannel* ch = NULL;
    TCHECK(0 == PmSockCreateChannel(threadCtx, 0, "t_fd_plain", &ch));
    if (ch) {
        TCHECK(0 == PmSockSetConnectAddress(ch, AF_INET, "127.0.0.1", port));
        PmSockSetUserData(ch, &run);
        TCHECK(0 == PmSockConnectPlain(ch, &on_connected));
        g_main_loop_run(run.loop);

        TCHECK_MSG(run.done && 0 == run.err, "connect failed: %d", (int)run.err);
        check_connected_socket("plain", PmSockGetFD(ch), port);
        check_closed("plain", ch);
        g_io_channel_unref((GIOChannel*)ch);
    }

    g_main_loop_unref(run.loop);
    (void)close(listenFd);
}

/** The legacy calls mojomail makes: PmNewIoChannel(), PmSocketConnect() */
static void
case_connect_legacy(GMainContext* const mctx)
{
    int port = 0;
    int const listenFd = make_listener(&port);
    if (listenFd < 0) {
        return;
    }

    ConnRun run;
    memset(&run, 0, sizeof(run));
    run.loop = g_main_loop_new(mctx, false);

    GError* gerr = NULL;
    GIOChannel* const gch = PmNewIoChannel("127.0.0.1", port, NULL, 0, &gerr);
    TCHECK(gch && !gerr);
    if (gch) {
        PmSockIOChannel* const ch = (PmSockIOChannel*)gch;
        TCHECK(-1 == PmSockGetFD(ch));

        TCHECK(0 == PmSocketConnect(gch, &run, &on_legacy_connected, &gerr));
        TCHECK(!gerr);
        g_main_loop_run(run.loop);

        TCHECK_MSG(run.done && !run.gerrSet, "legacy connect failed");
        check_connected_socket("legacy", PmSockGetFD(ch), port);
        check_closed("legacy", ch);
        g_io_channel_unref(gch);
    }
    if (gerr) {
        g_error_free(gerr);
    }

    g_main_loop_unref(run.loop);
    (void)close(listenFd);
}

int
main(void)
{
    PmSockThreadContext* threadCtx = NULL;
    if (PmSockThreadCtxNewFromGMain(NULL, "t_fd", &threadCtx)) {
        fprintf(stderr, "thread ctx creation failed\n");
        return 2;
    }
    GMainContext* const mctx = PmSockThreadCtxPeekGMainContext(threadCtx);

    case_new_channel(threadCtx);
    case_connected_fd(threadCtx);
    case_connect_plain(threadCtx, mctx);
    case_connect_legacy(mctx);

    PmSockThreadCtxUnref(threadCtx);

    return TEST_REPORT("test_fd");
}
