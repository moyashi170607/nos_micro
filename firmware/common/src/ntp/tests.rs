//! NTP のテスト
//! Scheduler と next_server は通信しないので、問い合わせの結果を渡して返り値を見る

use super::*;

fn ok() -> sntpc::Result<()> {
    Ok(())
}

fn fail() -> sntpc::Result<()> {
    Err(Error::Network)
}

fn kiss(code: KissOfDeathCode) -> sntpc::Result<()> {
    Err(Error::KissOfDeath(code))
}

// ---- next_server ----

/// 次のサーバーへ進み、末尾からは先頭へ回ること
#[test]
fn next_server_goes_round() {
    assert_eq!(next_server(&[false; 3], 0), Some(1));
    assert_eq!(next_server(&[false; 3], 2), Some(0));
}

/// 拒否済みを飛ばし、自分しか残っていなければ自分を、全部拒否なら None を返すこと
#[test]
fn next_server_skips_denied() {
    assert_eq!(next_server(&[false, true, false], 0), Some(2));
    assert_eq!(next_server(&[true, false, true], 1), Some(1));
    assert_eq!(next_server(&[true; 3], 0), None);
}

/// サーバーが 1 つだけでも動くこと
#[test]
fn next_server_with_single_server() {
    assert_eq!(next_server(&[false], 0), Some(0));
    assert_eq!(next_server(&[true], 0), None);
}

// ---- Scheduler ----

/// 成功したら同じサーバーで RESYNC 待つこと
#[test]
fn success_waits_resync() {
    let mut s = Scheduler::<3>::new();
    assert_eq!(s.on_result(&ok()), Next::Wait(RESYNC));
    assert_eq!(s.current(), 0);
}

/// RATE のたびに間隔を倍にし、BACKOFF_MAX で止まること。サーバーは替えない
#[test]
fn rate_doubles_interval_up_to_max() {
    let mut s = Scheduler::<3>::new();
    let minutes: Vec<u64> = (0..6)
        .map(|_| match s.on_result(&kiss(KissOfDeathCode::Rate)) {
            Next::Wait(d) => d.as_secs() / 60,
            next => panic!("{next:?}"),
        })
        .collect();
    assert_eq!(minutes, [20, 40, 80, 160, 240, 240]);
    assert_eq!(s.current(), 0);
}

/// RATE で延ばした間隔は、成功しても戻らないこと
#[test]
fn interval_stays_long_after_rate() {
    let mut s = Scheduler::<3>::new();
    s.on_result(&kiss(KissOfDeathCode::Rate));
    assert_eq!(s.on_result(&ok()), Next::Wait(RESYNC * 2));
}

/// DENY / RSTR を受けたら待たずに次のサーバーへ移り、間隔を RESYNC に戻すこと
#[test]
fn deny_moves_to_next_server_at_once() {
    for code in [KissOfDeathCode::Deny, KissOfDeathCode::Rstr] {
        let mut s = Scheduler::<3>::new();
        s.on_result(&kiss(KissOfDeathCode::Rate));
        assert_eq!(s.on_result(&kiss(code)), Next::Now);
        assert_eq!(s.current(), 1);
        assert_eq!(s.on_result(&ok()), Next::Wait(RESYNC));
    }
}

/// 拒否したサーバーには、失敗が続いても二度と戻らないこと
#[test]
fn denied_server_is_never_used_again() {
    let mut s = Scheduler::<3>::new();
    s.on_result(&kiss(KissOfDeathCode::Deny));
    let used: Vec<usize> = (0..MAX_FAILURES * 6)
        .map(|_| {
            s.on_result(&fail());
            s.current()
        })
        .collect();
    assert!(!used.contains(&0));
    assert!(used.contains(&1) && used.contains(&2));
}

/// 全サーバーに拒否されたら止まること
#[test]
fn stops_when_every_server_denies() {
    let mut s = Scheduler::<3>::new();
    assert_eq!(s.on_result(&kiss(KissOfDeathCode::Deny)), Next::Now);
    assert_eq!(s.on_result(&kiss(KissOfDeathCode::Rstr)), Next::Now);
    assert_eq!(s.on_result(&kiss(KissOfDeathCode::Deny)), Next::Stop);
}

/// MAX_FAILURES - 1 回までは同じサーバーで RETRY 待ち、MAX_FAILURES 回目で次へ移ること
#[test]
fn moves_on_after_max_failures() {
    let mut s = Scheduler::<3>::new();
    for _ in 1..MAX_FAILURES {
        assert_eq!(s.on_result(&fail()), Next::Wait(RETRY));
        assert_eq!(s.current(), 0);
    }
    assert_eq!(s.on_result(&fail()), Next::Wait(RETRY));
    assert_eq!(s.current(), 1);
}

/// 成功や RATE を挟むと、失敗の回数が 0 に戻ること
#[test]
fn success_and_rate_reset_failures() {
    for between in [ok(), kiss(KissOfDeathCode::Rate)] {
        let mut s = Scheduler::<3>::new();
        for _ in 1..MAX_FAILURES {
            s.on_result(&fail());
        }
        s.on_result(&between);
        for _ in 1..MAX_FAILURES {
            s.on_result(&fail());
        }
        assert_eq!(s.current(), 0);
    }
}

/// 失敗続きでサーバーを替えたら、RATE で延ばした間隔も RESYNC に戻ること
#[test]
fn switching_after_failures_resets_interval() {
    let mut s = Scheduler::<3>::new();
    s.on_result(&kiss(KissOfDeathCode::Rate));
    for _ in 0..MAX_FAILURES {
        s.on_result(&fail());
    }
    assert_eq!(s.current(), 1);
    assert_eq!(s.on_result(&ok()), Next::Wait(RESYNC));
}

/// ほかが全部拒否済みなら、失敗が続いても残った 1 つに送り続けること
#[test]
fn stays_on_last_server_left() {
    let mut s = Scheduler::<2>::new();
    s.on_result(&kiss(KissOfDeathCode::Deny));
    for _ in 0..MAX_FAILURES * 2 {
        assert_eq!(s.on_result(&fail()), Next::Wait(RETRY));
        assert_eq!(s.current(), 1);
    }
}

/// RATE / DENY / RSTR 以外の KoD は、ふつうの失敗として数えること
#[test]
fn other_kiss_codes_count_as_failure() {
    for code in [
        KissOfDeathCode::Init,
        KissOfDeathCode::Step,
        KissOfDeathCode::Experimental(*b"XABC"),
    ] {
        let mut s = Scheduler::<3>::new();
        for _ in 0..MAX_FAILURES {
            assert_eq!(s.on_result(&kiss(code)), Next::Wait(RETRY));
        }
        assert_eq!(s.current(), 1);
    }
}
