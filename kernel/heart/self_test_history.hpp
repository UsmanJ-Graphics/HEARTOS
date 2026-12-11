#pragma once

#include "state_machine.hpp"

namespace Heart
{
    /*
     * Boot self-test helper (kernel-only; header-only; no syscall, no ring-3
     * access). It makes the retained Heart history nonempty so the real
     * GET_HEART_RECORDS dispatcher path reaches its output-buffer check, then
     * puts the history back the way it found it.
     *
     * - Clean baseline (zero records, therefore NORMAL): one state-neutral
     *   record is added with Signal::AlertCleared. NORMAL + AlertCleared stays
     *   NORMAL, so Heart never enters ALERT/PROTECT/RECOVERY and no Instinct
     *   monitor or SecurityBreach path is involved. restore() then calls
     *   initialize(), which is exactly the clean baseline.
     * - Non-clean baseline: nothing is added or changed (history is already
     *   nonempty); restore() only verifies that nothing moved.
     *
     * restore() never discards history it did not create: if anything other
     * than the one seeded record is present it reports failure and leaves the
     * history alone. Intended for single-threaded early boot only; it is not
     * safe against concurrent Heart::report callers.
     */
    class ScopedSelfTestHistory
    {
    public:
        ScopedSelfTestHistory()
            : original_count_(record_count()),
              original_state_(current_state()),
              seeded_(false)
        {
            if (original_count_ == 0 && original_state_ == State::Normal)
                seeded_ = report(Signal::AlertCleared);
        }

        ScopedSelfTestHistory(const ScopedSelfTestHistory&) = delete;
        ScopedSelfTestHistory& operator=(const ScopedSelfTestHistory&) = delete;

        bool history_nonempty() const { return record_count() != 0; }
        bool seeded() const { return seeded_; }

        /* True only if history and state are back to what the constructor
           saw. Call once, after the test. */
        bool restore()
        {
            if (seeded_)
            {
                if (record_count() != 1 || current_state() != State::Normal)
                    return false;
                initialize();
                seeded_ = false;
                return original_count_ == 0 && record_count() == 0 &&
                       current_state() == State::Normal;
            }
            return record_count() == original_count_ &&
                   current_state() == original_state_;
        }

    private:
        uint64_t original_count_;
        State original_state_;
        bool seeded_;
    };
}
