// HexorTeam Linux Port — Original Linux implementation by HexorTeam.
// Source: https://github.com/HexorTeam/HexorSteamTools
// Ported by: Exphert

#include "include/DirectoryWatch.h"

#include <cerrno>
#include <poll.h>
#include <sys/inotify.h>
#include <unistd.h>
#include <vector>

namespace OSTPlatform::DirectoryWatch {

struct Watch::Impl {
    int fd = -1;
    int wd = -1;
    std::string dir;
    std::vector<uint8_t> buf;
};

Watch::Watch() : impl_(std::make_unique<Impl>()) {}
Watch::~Watch() { Cancel(); }
Watch::Watch(Watch&&) noexcept = default;
Watch& Watch::operator=(Watch&&) noexcept = default;

bool Watch::Open(const std::string& directory, uint32_t bufferSize) {
    Cancel();
    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (fd < 0) {
        return false;
    }
    constexpr uint32_t kMask =
        IN_CREATE | IN_DELETE | IN_MODIFY | IN_CLOSE_WRITE | IN_MOVED_FROM | IN_MOVED_TO;
    int wd = inotify_add_watch(fd, directory.c_str(), kMask);
    if (wd < 0) {
        close(fd);
        return false;
    }
    impl_->fd = fd;
    impl_->wd = wd;
    impl_->dir = directory;
    impl_->buf.resize(bufferSize > 4096 ? bufferSize : 4096);
    return true;
}

bool Watch::IssueRead() {
    return IsOpen();
}

std::vector<Change> Watch::Drain() {
    std::vector<Change> out;
    if (!IsOpen()) {
        return out;
    }
    for (;;) {
        const ssize_t n = read(impl_->fd, impl_->buf.data(), impl_->buf.size());
        if (n <= 0) {
            break;
        }
        ssize_t pos = 0;
        while (pos < n) {
            const auto* ev = reinterpret_cast<const struct inotify_event*>(impl_->buf.data() + pos);
            if (ev->len > 0 && ev->name[0] != '\0') {
                Change ch{};
                ch.relativePath = ev->name;
                if (ev->mask & IN_CREATE) ch.action = ChangeAction::Added;
                else if (ev->mask & IN_DELETE) ch.action = ChangeAction::Removed;
                else if (ev->mask & IN_MOVED_FROM) ch.action = ChangeAction::RenamedOldName;
                else if (ev->mask & IN_MOVED_TO) ch.action = ChangeAction::RenamedNewName;
                else ch.action = ChangeAction::Modified;
                out.push_back(std::move(ch));
            }
            pos += static_cast<ssize_t>(sizeof(struct inotify_event) + ev->len);
        }
    }
    return out;
}

void Watch::Cancel() {
    if (!impl_) {
        return;
    }
    if (impl_->fd >= 0) {
        if (impl_->wd >= 0) {
            inotify_rm_watch(impl_->fd, impl_->wd);
        }
        close(impl_->fd);
    }
    impl_->fd = -1;
    impl_->wd = -1;
}

bool Watch::IsOpen() const {
    return impl_ && impl_->fd >= 0 && impl_->wd >= 0;
}

const std::string& Watch::Directory() const {
    static const std::string kEmpty;
    return impl_ ? impl_->dir : kEmpty;
}

WaitResult WaitAny(std::span<Watch*> watches, uint32_t timeoutMs) {
    if (watches.empty()) {
        return {WaitStatus::Failed, 0};
    }
    std::vector<struct pollfd> pfds(watches.size());
    for (size_t i = 0; i < watches.size(); ++i) {
        pfds[i].fd = (watches[i] && watches[i]->IsOpen()) ? watches[i]->impl_->fd : -1;
        pfds[i].events = POLLIN;
        pfds[i].revents = 0;
    }
    const int rc = poll(pfds.data(), static_cast<nfds_t>(pfds.size()), static_cast<int>(timeoutMs));
    if (rc < 0) {
        return {WaitStatus::Failed, 0};
    }
    if (rc == 0) {
        return {WaitStatus::Timeout, 0};
    }
    for (size_t i = 0; i < pfds.size(); ++i) {
        if (pfds[i].revents & POLLIN) {
            return {WaitStatus::Signaled, i};
        }
    }
    return {WaitStatus::Failed, 0};
}

} // namespace OSTPlatform::DirectoryWatch
