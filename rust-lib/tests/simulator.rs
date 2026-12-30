//! The module against the Keycard applet in jCardSim, built from its source: `sim/` serves it.
//! `KEYCARD_SIMULATOR=host:port` names a 4.0 card and `KEYCARD_SIMULATOR_V3` a 3.x one, which pairs.
//! Each test starts from a factory-fresh card, set up with PIN 123456 and the BIP39 test phrase's
//! key, so the tests share each card one at a time.

#![cfg(feature = "simulator")]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use bitcoin::bip32::{DerivationPath, Xpriv, Xpub};
use bitcoin::secp256k1::Secp256k1;
use keycard_module::accounts;
use keycard_module::link::{Simulator, TcpLink};
use keycard_module::signer::{
    AddEntry, AddRequest, ChangePinRequest, KeycardSigner, PairRequest, Quiet, TrustRequest,
    UnblockRequest,
};
use keycard_module::sim::{self, Setup};
use keycard_module::store::Store;
use logos_signer_interface::conformance::{self, Fixture};
use logos_signer_interface::{
    verify, Account, Chain, ErrorCode, Family, HashItem, JobState, Payload, Scheme, Secret,
    SignRequest, Signer, UnlockKeyRequest,
};

/// BIP86's test vectors, from bitcoin/bips (fetched 2026-10-10), for the "abandon … about"
/// mnemonic: the root key, and account 0's xpub.
const BIP86_ROOTPRIV: &str = "xprv9s21ZrQH143K3GJpoapnV8SFfukcVBSfeCficPSGfubmSFDxo1kuHnLisriDvSnRRuL2Qrg5ggqHKNVpxR86QEC8w35uxmGoggxtQTPvfUu";
const BIP86_XPUB: &str = "xpub6BgBgsespWvERF3LHQu6CnqdvfEvtMcQjYrcRzx53QJjSxarj2afYWcLteoGVky7D3UKDP9QyrLprQ3VCECoY49yfdDEHGCtMMj92pReUsQ";
/// BIP84's account 0 zpub, from the same fetch; compared past its version bytes.
const BIP84_ZPUB: &str = "zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs";

const PIN: &str = "123456";
const PUK: &str = "987654321098";

/// Each card is one, so the tests take turns at it.
fn turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

fn turn_v3() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

/// The simulator `var` names, or `None` to skip; CI sets `KEYCARD_SIMULATOR_REQUIRED` so that a
/// missing one fails instead.
fn named(var: &str) -> Option<String> {
    match std::env::var(var) {
        Ok(a) if !a.trim().is_empty() => Some(a.trim().to_string()),
        _ if std::env::var_os("KEYCARD_SIMULATOR_REQUIRED").is_some() => {
            panic!("{var} names no simulator")
        }
        _ => {
            eprintln!("{var} names no simulator: skipped");
            None
        }
    }
}

fn simulator() -> Option<String> {
    named("KEYCARD_SIMULATOR")
}

/// A factory-fresh card set up with `setup`, and a signer in front of it.
fn rig(addr: &str, setup: &Setup) -> KeycardSigner {
    sim::fresh(addr).expect("a fresh card");
    sim::personalize(addr, setup).expect("the card set up");
    KeycardSigner::new(
        Box::new(Simulator::new(addr)),
        Store::new(),
        Box::new(Quiet),
    )
}

fn add(k: &KeycardSigner, families: Vec<Family>, chain: Chain) -> Vec<Account> {
    exported(k, add_request(families, chain)).unwrap_or_else(|e| panic!("export failed: {e}"))
}

/// An export's accounts, or why it failed, once it ends.
fn exported(k: &KeycardSigner, req: AddRequest) -> Result<Vec<Account>, String> {
    let job = k.add_accounts(req).map_err(|e| e.message)?;
    let start = Instant::now();
    loop {
        let st = k.add_status(&job).expect("the export's status");
        match st.state {
            "done" => return Ok(st.accounts),
            "failed" => return Err(st.error.unwrap_or_default()),
            _ => {}
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "the export never ended"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn add_request(families: Vec<Family>, chain: Chain) -> AddRequest {
    AddRequest {
        families,
        chain,
        account: 0,
        label: None,
        entries: Vec::new(),
        preview: false,
        from_preview: false,
        reader: None,
        card_id: None,
        pin: Secret::new(PIN),
    }
}

fn entry(family: Family, account: u32, chain: Option<Chain>, label: Option<&str>) -> AddEntry {
    AddEntry {
        family,
        account,
        chain,
        label: label.map(Into::into),
    }
}

fn settle(k: &mut KeycardSigner, job: &str) -> JobState {
    let start = Instant::now();
    loop {
        let st = k.status(job).expect("status");
        if st.state.is_final() {
            return st.state;
        }
        assert!(
            start.elapsed() < Duration::from_secs(60),
            "job {job} never settled"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn request(account: &Account, pin: Option<&str>) -> SignRequest {
    SignRequest {
        account: account.id.clone(),
        payload: Payload::Hash {
            items: conformance::items_for(account),
        },
        secret: pin.map(Secret::new),
        xpub: None,
    }
}

#[test]
fn its_accounts_are_the_published_ones_for_the_test_phrase() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let k = rig(&addr, &Setup::default());
    let got = add(
        &k,
        vec![Family::Evm, Family::Bitcoin, Family::BitcoinTaproot],
        Chain::Main,
    );
    // Unnamed, an account keeps no name: apps show its kind and address.
    assert!(got.iter().all(|a| a.label.is_none()), "{got:?}");
    let secp = Secp256k1::new();
    let root = Xpriv::from_str(BIP86_ROOTPRIV).unwrap();
    let evm = root
        .derive_priv(
            &secp,
            &DerivationPath::from_str(accounts::EVM_PATH).unwrap(),
        )
        .unwrap();
    assert_eq!(
        got[0].address.as_deref(),
        Some(accounts::evm_address(&evm.private_key.public_key(&secp)).as_str())
    );
    let ours = bitcoin::base58::decode_check(got[1].xpub.as_deref().unwrap()).unwrap();
    let bip84 = bitcoin::base58::decode_check(BIP84_ZPUB).unwrap();
    assert_eq!(&ours[4..], &bip84[4..]);
    assert_eq!(got[2].xpub.as_deref(), Some(BIP86_XPUB));
    // Published BIP84/BIP86 first-receive vectors, not addresses computed by our helper.
    assert_eq!(
        accounts::address_preview(&got[0]).unwrap()["address"],
        got[0].address.as_deref().unwrap()
    );
    assert_eq!(
        accounts::address_preview(&got[0]).unwrap()["path"],
        accounts::EVM_PATH
    );
    assert_eq!(
        accounts::address_preview(&got[1]).unwrap()["address"],
        "bc1qcr8te4kr609gcawutmrza0j4xv80jy8z306fyu"
    );
    assert_eq!(
        accounts::address_preview(&got[1]).unwrap()["path"],
        "m/84'/0'/0'/0/0"
    );
    assert_eq!(
        accounts::address_preview(&got[2]).unwrap()["address"],
        "bc1p5cyxnuxmeuwuvkwfem96lqzszd02n6xdcjrs20cac6yqjjwudpxqkedrcr"
    );
    let mut offline = got[2].clone();
    offline.available = false;
    assert_eq!(
        accounts::address_preview(&offline).unwrap(),
        accounts::address_preview(&got[2]).unwrap()
    );
    offline.chain = Some(Chain::Test);
    assert!(
        accounts::address_preview(&offline).is_err(),
        "mismatched networks must not produce a copyable address"
    );
    let mut test_xpub = Xpub::from_str(offline.xpub.as_ref().unwrap()).unwrap();
    test_xpub.network = bitcoin::NetworkKind::Test;
    offline.xpub = Some(test_xpub.to_string());
    assert!(accounts::address_preview(&offline).unwrap()["address"]
        .as_str()
        .unwrap()
        .starts_with("tb1p"));
    offline.xpub = Some("invalid".into());
    assert!(accounts::address_preview(&offline).is_err());

    let fingerprint = hex::encode(Xpub::from_priv(&secp, &root).fingerprint().to_bytes());
    assert_eq!(got[1].fingerprint.as_deref(), Some(fingerprint.as_str()));
    assert_eq!(got[1].id, format!("keycard-{fingerprint}-84-0-0"));
    // The EVM address names the same wallet as the card's Bitcoin accounts.
    assert_eq!(got[0].fingerprint, got[1].fingerprint);
}

#[test]
fn it_passes_the_conformance_suite() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let mut k = rig(&addr, &Setup::default());
    add(
        &k,
        vec![Family::Evm, Family::Bitcoin, Family::BitcoinTaproot],
        Chain::Test,
    );
    conformance::run(
        &mut k,
        &Fixture {
            secret: Some(Secret::new(PIN)),
            wrong_secret: Some(Secret::new("654321")),
        },
        &mut |_, _| std::thread::sleep(Duration::from_millis(100)),
    );
}

#[test]
fn a_blocked_pin_is_unblocked_with_the_puk() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let mut k = rig(&addr, &Setup::default());
    let evm = add(&k, vec![Family::Evm], Chain::Test).remove(0);
    for left in [2, 1] {
        let e = k.sign(request(&evm, Some("000000"))).unwrap_err();
        assert_eq!(e.code, ErrorCode::WrongSecret);
        assert!(
            e.message.contains(&format!("{left} tries left")),
            "{}",
            e.message
        );
        let tries = k.cards()[0].card.as_ref().and_then(|c| c.pin_retries);
        assert_eq!(
            tries,
            Some(left),
            "the card is read again after each session"
        );
    }
    let e = k.sign(request(&evm, Some("000000"))).unwrap_err();
    assert_eq!(e.code, ErrorCode::Unavailable, "{}", e.message);
    assert!(e.message.contains("blocked"), "{}", e.message);
    let e = k.sign(request(&evm, Some(PIN))).unwrap_err();
    assert!(
        e.message.contains("blocked"),
        "the right PIN no longer opens it: {}",
        e.message
    );

    let wrong = k.unblock_pin(UnblockRequest {
        reader: None,
        puk: Secret::new("000000000000"),
        new_pin: Secret::new("111111"),
    });
    assert_eq!(wrong.unwrap_err().code, ErrorCode::WrongSecret);
    assert_eq!(tries(&k), (Some(0), Some(4)));
    k.unblock_pin(UnblockRequest {
        reader: None,
        puk: Secret::new(PUK),
        new_pin: Secret::new("111111"),
    })
    .expect("unblocked");
    assert_eq!(tries(&k), (Some(3), Some(5)));
    its_tries_follow_a_signature(&mut k, &evm, "111111");

    let wrong = k.change_pin(ChangePinRequest {
        reader: None,
        pin: Secret::new("000000"),
        new_pin: Secret::new(PIN),
    });
    assert_eq!(wrong.unwrap_err().code, ErrorCode::WrongSecret);
    assert_eq!(tries(&k), (Some(2), Some(5)));
    k.change_pin(ChangePinRequest {
        reader: None,
        pin: Secret::new("111111"),
        new_pin: Secret::new(PIN),
    })
    .expect("PIN changed back");
    assert_eq!(tries(&k), (Some(3), Some(5)));
    let job = k.sign(request(&evm, Some(PIN))).expect("signs");
    assert_eq!(settle(&mut k, &job), JobState::Done);
}

/// Through JSON, so the names on the wire are checked too.
fn tries(k: &KeycardSigner) -> (Option<u64>, Option<u64>) {
    let entry = serde_json::to_value(k.cards().remove(0)).expect("a cards entry");
    (entry["pinRetries"].as_u64(), entry["pukRetries"].as_u64())
}

fn available(k: &KeycardSigner) -> bool {
    k.routing_connections()["connections"][0]["available"] == true
}

fn its_tries_follow_a_signature(k: &mut KeycardSigner, account: &Account, pin: &str) {
    assert!(k.sign(request(account, Some("000000"))).is_err());
    assert_eq!(tries(k), (Some(2), Some(5)));
    let job = k.sign(request(account, Some(pin))).expect("signs");
    assert_eq!(settle(k, &job), JobState::Done);
    assert_eq!(
        tries(k),
        (Some(3), Some(5)),
        "the right PIN gives the tries back"
    );
}

fn its_tries_follow_each_session(k: &KeycardSigner) {
    assert_eq!(tries(k), (Some(3), Some(5)));
    for left in [2, 1, 0] {
        let wrong = admin_request(
            k,
            "change_pin",
            serde_json::json!({"pin":"999999","newPin":"234567"}),
        );
        assert!(k.administer(wrong).is_err());
        assert_eq!(tries(k), (Some(left), Some(5)));
        assert_eq!(available(k), left > 0, "a blocked card takes no request");
    }
    let wrong = admin_request(
        k,
        "unblock_pin",
        serde_json::json!({"puk":"000000000000","newPin":"234567"}),
    );
    assert!(k.administer(wrong).is_err());
    assert_eq!(tries(k), (Some(0), Some(4)));
    admin(
        k,
        "unblock_pin",
        serde_json::json!({"puk":PUK,"newPin":"234567"}),
    );
    assert_eq!(tries(k), (Some(3), Some(5)));
    assert!(available(k));
}

#[test]
fn cards_tell_the_pin_and_puk_tries_left() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let k = rig(&addr, &Setup::default());
    its_tries_follow_each_session(&k);
    admin(
        &k,
        "factory_reset",
        serde_json::json!({"confirmation":"RESET"}),
    );
    assert_eq!(tries(&k), (None, None), "a card not set up has no PIN");
}

/// What a forged card answers to a command, given the card's own answer: `None` drops the link.
type Forgery = fn(&[u8], Vec<u8>) -> Option<Vec<u8>>;

/// A link to the card at `addr` whose answers go through `forge`.
fn forged(addr: &str, forge: Forgery) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let here = listener.local_addr().expect("its address").to_string();
    let addr = addr.to_string();
    std::thread::spawn(move || {
        while let Ok((client, _)) = listener.accept() {
            let addr = addr.clone();
            std::thread::spawn(move || relay(client, &addr, forge));
        }
    });
    here
}

fn relay(mut client: TcpStream, addr: &str, forge: Forgery) -> std::io::Result<()> {
    let mut card = TcpLink::connect(addr)?;
    loop {
        let mut len = [0u8; 4];
        client.read_exact(&mut len)?;
        let mut apdu = vec![0u8; u32::from_be_bytes(len) as usize];
        client.read_exact(&mut apdu)?;
        let Some(answer) = forge(&apdu, card.exchange(&apdu)?) else {
            return Ok(());
        };
        client.write_all(&((answer.len() - 2) as u32).to_be_bytes())?;
        client.write_all(&answer)?;
    }
}

/// SELECT's answer, when the card gave one.
fn selected(apdu: &[u8], answer: &[u8]) -> bool {
    apdu.starts_with(&[0x00, 0xa4]) && answer.len() > 102 && answer.ends_with(&[0x90, 0x00])
}

/// Put `certificate` in SELECT's answer, in place of the card's.
fn show(answer: &mut [u8], certificate: &[u8; 98]) {
    let at = answer.len() - 100;
    answer[at..at + 98].copy_from_slice(certificate);
}

/// SELECT's answer with `certificate` attached, where the card sent none.
fn attach(answer: &[u8], certificate: &[u8; 98]) -> Vec<u8> {
    let head = if answer[1] == 0x81 { 3 } else { 2 };
    let mut told = answer[head..answer.len() - 2].to_vec();
    told.extend_from_slice(&[0x8a, 98]);
    told.extend_from_slice(certificate);
    let mut shown = vec![0xa4, 0x81, told.len() as u8];
    shown.extend(told);
    shown.extend_from_slice(&[0x90, 0x00]);
    shown
}

/// OPEN SECURE CHANNEL's answer from a 4.0 card: its key for the session, then its signature.
fn opened(apdu: &[u8], answer: &[u8]) -> bool {
    apdu.get(1) == Some(&0x10) && answer.len() > 67 && answer.ends_with(&[0x90, 0x00])
}

/// A card that answers OPEN SECURE CHANNEL with a status word.
fn refusing(apdu: &[u8], answer: Vec<u8>) -> Option<Vec<u8>> {
    Some(if apdu.get(1) == Some(&0x10) {
        vec![0x6f, 0x00]
    } else {
        answer
    })
}

/// A card whose link drops at OPEN SECURE CHANNEL.
fn dropping(apdu: &[u8], answer: Vec<u8>) -> Option<Vec<u8>> {
    (apdu.get(1) != Some(&0x10)).then_some(answer)
}

/// What a module that never saw the card behind `link` lists for it.
fn first_look(link: &str) -> KeycardSigner {
    KeycardSigner::new(
        Box::new(Simulator::new(link)),
        Store::new(),
        Box::new(Quiet),
    )
}

#[test]
fn a_card_whose_channel_fails_tells_the_pin_tries_of_its_select() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let k = rig(&addr, &Setup::default());
    let (refusing, dropping) = (forged(&addr, refusing), forged(&addr, dropping));
    let seen = || {
        let seen = [&refusing, &dropping].map(|link| tries(&first_look(link)));
        assert_eq!(seen[0], seen[1], "a refusal and a lost link read alike");
        seen[0]
    };
    assert_eq!(seen(), (Some(3), None));
    for _ in 0..3 {
        let wrong = admin_request(
            &k,
            "change_pin",
            serde_json::json!({"pin":"999999","newPin":"234567"}),
        );
        assert!(k.administer(wrong).is_err());
    }
    assert_eq!(seen(), (Some(0), None));
}

const UNPROVEN: &str = "this card did not prove its identity: it may not be genuine";

fn refused_as_unproven(link: &str, what: &str) {
    let k = first_look(link);
    let card = k.cards().remove(0);
    assert!(card.card.is_none(), "{what}: {card:?}");
    assert_eq!(card.error.as_deref(), Some(UNPROVEN), "{what}");
    assert!(card.untrusted.is_none(), "{what}: nothing to trust");
    assert_eq!(
        k.routing_connections()["connections"],
        serde_json::json!([]),
        "{what}: no connection to send a request to"
    );
    assert!(
        exported(&k, add_request(vec![Family::Evm], Chain::Test)).is_err(),
        "{what}"
    );
}

#[test]
fn a_card_showing_another_cards_certificate_or_none_is_refused() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let k = rig(&addr, &Setup::default());
    assert!(k.cards()[0].card.is_some(), "the card itself is genuine");

    // Another card's certificate, which Keycard's CA signed too, as a counterfeit would show.
    let borrowed = forged(&addr, |apdu, mut answer| {
        if selected(apdu, &answer) {
            let theirs = sim::certificate_by(&Setup::default().ca, &sim::OTHER_IDENTITY_SECRET);
            show(&mut answer, &theirs);
        }
        Some(answer)
    });
    refused_as_unproven(&borrowed, "another card's certificate");

    let none = forged(&addr, |apdu, answer| {
        if !selected(apdu, &answer) {
            return Some(answer);
        }
        let head = if answer[1] == 0x81 { 3 } else { 2 };
        let rest = &answer[head..answer.len() - 102];
        let mut told = vec![0xa4];
        if rest.len() > 0x7f {
            told.push(0x81);
        }
        told.push(rest.len() as u8);
        told.extend_from_slice(rest);
        told.extend_from_slice(&[0x90, 0x00]);
        Some(told)
    });
    refused_as_unproven(&none, "no certificate");
}

#[test]
fn a_card_not_set_up_proves_its_identity_too() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let holds = Setup::default().identity;

    sim::fresh(&addr).expect("a fresh card");
    let theirs = sim::certificate_by(&Setup::default().ca, &sim::OTHER_IDENTITY_SECRET);
    sim::identify(&addr, &theirs, &holds).expect("an identity");
    refused_as_unproven(&addr, "a counterfeit not set up");

    sim::fresh(&addr).expect("a fresh card");
    sim::identify(&addr, &sim::certificate(), &holds).expect("an identity");
    let listed = |link: &str, what: &str| {
        let card = first_look(link).cards().remove(0);
        assert!(card.error.is_none(), "{what}: {card:?}");
        assert!(!card.card.expect(what).initialized, "{what}");
    };
    listed(&addr, "a genuine card");
    listed(&forged(&addr, refusing), "one that refuses the handshake");
    listed(&forged(&addr, dropping), "one whose link drops");

    let k = first_look(&addr);
    admin(
        &k,
        "initialize",
        serde_json::json!({"newPin":PIN,"puk":PUK}),
    );
    assert_eq!(tries(&k), (Some(3), Some(5)), "set up after that handshake");
}

#[test]
fn a_handshake_answer_that_proves_nothing_refuses_the_card() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let _k = rig(&addr, &Setup::default());
    let spoiled: [(&str, Forgery); 4] = [
        ("a signature that is not the card's", |apdu, mut answer| {
            if opened(apdu, &answer) {
                let last = answer.len() - 3;
                answer[last] ^= 1;
            }
            Some(answer)
        }),
        ("a signature that doesn't parse", |apdu, mut answer| {
            if opened(apdu, &answer) {
                answer[65] = 0x31;
            }
            Some(answer)
        }),
        ("a session key that doesn't parse", |apdu, mut answer| {
            if opened(apdu, &answer) {
                answer[0] = 0x05;
            }
            Some(answer)
        }),
        ("an answer too short for both", |apdu, answer| {
            Some(if opened(apdu, &answer) {
                [&answer[..10], &[0x90, 0x00]].concat()
            } else {
                answer
            })
        }),
    ];
    for (what, forge) in spoiled {
        refused_as_unproven(&forged(&addr, forge), what);
    }
}

#[test]
fn a_3x_card_that_shows_a_certificate_is_listed_without_it() {
    let Some(addr) = named("KEYCARD_SIMULATOR_V3") else {
        return;
    };
    let _turn = turn_v3();
    let k = rig(&addr, &Setup::default());
    let own = k.cards().remove(0).card.expect("a Keycard");
    let shows: [(&str, Forgery); 2] = [
        ("a genuine card's", |apdu, answer| {
            Some(if selected(apdu, &answer) {
                attach(&answer, &sim::certificate())
            } else {
                answer
            })
        }),
        ("one Keycard didn't sign", |apdu, answer| {
            Some(if selected(apdu, &answer) {
                let theirs =
                    sim::certificate_by(&sim::OTHER_CA_SECRET, &sim::OTHER_IDENTITY_SECRET);
                attach(&answer, &theirs)
            } else {
                answer
            })
        }),
    ];
    for (what, forge) in shows {
        let listed = first_look(&forged(&addr, forge)).cards().remove(0);
        assert_eq!(listed.card, Some(own.clone()), "{what}: {listed:?}");
    }
}

#[test]
fn a_3x_card_tells_its_tries_while_paired() {
    let Some(addr) = named("KEYCARD_SIMULATOR_V3") else {
        return;
    };
    let _turn = turn_v3();
    let k = rig(&addr, &Setup::default());
    assert_eq!(tries(&k), (None, None), "no secure channel yet");
    k.pair(PairRequest {
        reader: None,
        pairing_password: Secret::new(Setup::default().pairing_password),
    })
    .expect("paired");
    its_tries_follow_each_session(&k);
    let slot = admin(&k, "status", serde_json::json!({}))["pairingSlot"].clone();
    admin(
        &k,
        "unpair",
        serde_json::json!({"pin":"234567","slot":slot}),
    );
    assert_eq!(tries(&k), (None, None), "no secure channel any more");
}

#[test]
fn a_card_holding_another_key_signs_nothing_for_this_one() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let mut k = rig(&addr, &Setup::default());
    let accounts = add(&k, vec![Family::Evm, Family::Bitcoin], Chain::Test);
    assert!(k.accounts().unwrap().iter().all(|a| a.available));

    sim::fresh(&addr).unwrap();
    sim::personalize(
        &addr,
        &Setup {
            phrase: Some(
                "legal winner thank year wave sausage worth useful legal winner thank yellow"
                    .into(),
            ),
            ..Setup::default()
        },
    )
    .unwrap();
    k.refresh();
    assert!(k.accounts().unwrap().iter().all(|a| !a.available));
    for a in &accounts {
        let e = k.sign(request(a, Some(PIN))).unwrap_err();
        assert_eq!(e.code, ErrorCode::Unavailable, "{}: {}", a.id, e.message);
    }
}

#[test]
fn a_bitcoin_item_signs_only_below_its_account() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let mut k = rig(&addr, &Setup::default());
    let tr = add(&k, vec![Family::BitcoinTaproot], Chain::Test).remove(0);
    let base = tr.path.clone().unwrap();
    for (path, scheme) in [
        (format!("{base}/0'/1"), Scheme::Bip86),
        ("m/86'/1'/1'/0/0".to_string(), Scheme::Bip86),
        (format!("{base}/0/1"), Scheme::Ecdsa),
    ] {
        let r = SignRequest {
            account: tr.id.clone(),
            payload: Payload::Hash {
                items: vec![HashItem {
                    path: Some(path.clone()),
                    scheme,
                    digest: hex::encode([5u8; 32]),
                }],
            },
            secret: Some(Secret::new(PIN)),
            xpub: None,
        };
        assert_eq!(k.sign(r).unwrap_err().code, ErrorCode::Invalid, "{path}");
    }
    // Change and receive keys both sign, and each signature checks against the account.
    let items: Vec<HashItem> = ["0/0", "1/7", "0/41"]
        .iter()
        .map(|tail| HashItem {
            path: Some(format!("{base}/{tail}")),
            scheme: Scheme::Bip86,
            digest: hex::encode([tail.len() as u8; 32]),
        })
        .collect();
    let job = k
        .sign(SignRequest {
            account: tr.id.clone(),
            payload: Payload::Hash {
                items: items.clone(),
            },
            secret: Some(Secret::new(PIN)),
            xpub: None,
        })
        .unwrap();
    assert_eq!(settle(&mut k, &job), JobState::Done);
    let sigs = k.result(&job).unwrap();
    assert_eq!(sigs.len(), 3);
    for s in &sigs {
        verify::check(&tr, &items[s.item], s).unwrap();
        assert_eq!(
            s.pubkey.len(),
            64,
            "a taproot answer names the x-only output key"
        );
    }
}

#[test]
fn the_alternate_pin_opens_another_wallet_and_signs_nothing_here() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let mut k = rig(&addr, &Setup::default());
    let evm = add(&k, vec![Family::Evm], Chain::Test).remove(0);
    // Applet 4.0 took the PUK's first six digits as the alternate PIN: it opens the card, whose
    // keys are then another wallet's.
    let job = k
        .sign(request(&evm, Some(&PUK[..6])))
        .expect("the alternate PIN opens the card");
    assert_eq!(settle(&mut k, &job), JobState::Failed);
    let e = k.status(&job).unwrap().error.unwrap();
    assert_eq!(e.code, ErrorCode::Unavailable, "{}", e.message);
    assert!(e.message.contains("alternate"), "{}", e.message);
    let job = k.sign(request(&evm, Some(PIN))).expect("the PIN signs");
    assert_eq!(settle(&mut k, &job), JobState::Done);
}

#[test]
fn a_3x_card_is_paired_once_then_signs() {
    let Some(addr) = named("KEYCARD_SIMULATOR_V3") else {
        return;
    };
    let _turn = turn_v3();
    let mut k = rig(&addr, &Setup::default());
    let card = k.cards().remove(0);
    let info = card.card.clone().expect("a Keycard");
    assert_eq!(info.secure_channel, 1, "{card:?}");
    assert!(!info.taproot && !card.paired, "{card:?}");

    let e = k
        .add_accounts(add_request(vec![Family::Evm], Chain::Test))
        .unwrap_err();
    assert_eq!(e.code, ErrorCode::Unavailable);
    assert!(e.message.contains("pair"), "{}", e.message);
    let wrong = k.pair(PairRequest {
        reader: None,
        pairing_password: Secret::new("not the password"),
    });
    assert_eq!(wrong.unwrap_err().code, ErrorCode::WrongSecret);
    k.pair(PairRequest {
        reader: None,
        pairing_password: Secret::new(Setup::default().pairing_password),
    })
    .expect("paired");
    assert!(k.cards()[0].paired);

    let e = exported(&k, add_request(vec![Family::BitcoinTaproot], Chain::Test)).unwrap_err();
    assert!(e.contains("4.0"), "taproot needs applet 4.0: {e}");
    let got = add(&k, vec![Family::Evm, Family::Bitcoin], Chain::Test);
    assert_eq!(got.len(), 2);
    its_tries_follow_a_signature(&mut k, &got[0], PIN);
    conformance::run(
        &mut k,
        &Fixture {
            secret: Some(Secret::new(PIN)),
            wrong_secret: Some(Secret::new("654321")),
        },
        &mut |_, _| std::thread::sleep(Duration::from_millis(100)),
    );
}

#[test]
fn a_card_keycard_did_not_sign_is_used_only_once_the_person_trusts_it() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let unsigned = |identity| Setup {
        ca: sim::OTHER_CA_SECRET,
        identity,
        ..Setup::default()
    };
    let mut k = rig(&addr, &unsigned(sim::OTHER_IDENTITY_SECRET));
    let card = k.cards().remove(0);
    assert!(card.card.is_none(), "{card:?}");
    assert!(
        card.error
            .as_deref()
            .unwrap_or("")
            .contains("not signed by Keycard"),
        "{card:?}"
    );
    let identity = card.untrusted.clone().expect("its identity, to trust");
    assert!(exported(&k, add_request(vec![Family::Evm], Chain::Test)).is_err());

    let trust = |identity: &str| TrustRequest {
        reader: None,
        identity: identity.into(),
    };
    let e = k
        .trust_card(trust(&format!("02{}", "11".repeat(32))))
        .unwrap_err();
    assert_eq!(
        e.code,
        ErrorCode::Invalid,
        "only a card refused in a reader now"
    );
    k.trust_card(trust(&identity)).expect("trusted");
    let info = k.cards()[0].card.clone().expect("used once trusted");
    assert!(info.trusted_by_person);
    assert_eq!(info.identity.as_deref(), Some(identity.as_str()));
    let evm = add(&k, vec![Family::Evm], Chain::Test).remove(0);
    let job = k.sign(request(&evm, Some(PIN))).expect("signs");
    assert_eq!(settle(&mut k, &job), JobState::Done);

    assert!(k.forget_card(&identity).unwrap());
    let card = k.cards().remove(0);
    assert_eq!(
        card.untrusted.as_deref(),
        Some(identity.as_str()),
        "refused again"
    );
    assert!(!k.forget_card(&identity).unwrap());
    k.trust_card(trust(&identity)).expect("trusted again");

    // Another card Keycard didn't sign is still refused.
    sim::fresh(&addr).unwrap();
    sim::personalize(&addr, &unsigned([0x3c; 32])).unwrap();
    k.refresh();
    let other = k.cards().remove(0);
    assert!(other.card.is_none(), "{other:?}");
    assert!(other.untrusted.is_some() && other.untrusted != Some(identity));
}

#[test]
fn a_card_that_does_not_prove_its_identity_is_not_trusted() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let not_trusted = |link: &str, what: &str| {
        let k = first_look(link);
        let identity = k.cards().remove(0).untrusted.expect(what);
        let refusal = k
            .trust_card(TrustRequest {
                reader: None,
                identity: identity.clone(),
            })
            .expect_err(what);
        let card = k.cards().remove(0);
        assert_eq!(
            card.untrusted.as_ref(),
            Some(&identity),
            "{what}: still to trust"
        );
        assert!(!k.forget_card(&identity).unwrap(), "{what}: no trust kept");
        refusal.message
    };

    sim::fresh(&addr).expect("a fresh card");
    let theirs = sim::certificate_by(&sim::OTHER_CA_SECRET, &sim::OTHER_IDENTITY_SECRET);
    sim::identify(&addr, &theirs, &Setup::default().identity).expect("an identity");
    let counterfeit = "one whose certificate names a key it doesn't hold";
    assert_eq!(not_trusted(&addr, counterfeit), UNPROVEN);

    let unsigned = Setup {
        ca: sim::OTHER_CA_SECRET,
        identity: sim::OTHER_IDENTITY_SECRET,
        ..Setup::default()
    };
    let _k = rig(&addr, &unsigned);
    for (what, forge) in [
        ("one that refuses the handshake", refusing as Forgery),
        ("one whose link drops", dropping),
    ] {
        assert_ne!(not_trusted(&forged(&addr, forge), what), UNPROVEN, "{what}");
    }
}

#[test]
fn no_card_is_trusted_in_the_place_of_the_one_refused() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    static SWAPPED: AtomicBool = AtomicBool::new(false);
    fn unsigned_for(identity: &[u8; 32]) -> [u8; 98] {
        sim::certificate_by(&sim::OTHER_CA_SECRET, identity)
    }
    /// A card refused at its first SELECT, then one whose SELECT answers `next`.
    fn swapped(apdu: &[u8], mut answer: Vec<u8>, next: fn(Vec<u8>) -> Vec<u8>) -> Vec<u8> {
        if !selected(apdu, &answer) {
            return answer;
        }
        if SWAPPED.swap(true, Ordering::SeqCst) {
            return next(answer);
        }
        show(&mut answer, &unsigned_for(&sim::OTHER_IDENTITY_SECRET));
        answer
    }
    let _k = rig(&addr, &Setup::default());
    let swaps: [(&str, Forgery); 3] = [
        ("a genuine card took its place", |apdu, answer| {
            Some(swapped(apdu, answer, |genuine| genuine))
        }),
        (
            "another card Keycard didn't sign took its place",
            |apdu, answer| {
                Some(swapped(apdu, answer, |mut other| {
                    show(&mut other, &unsigned_for(&[0x3c; 32]));
                    other
                }))
            },
        ),
        (
            "a card that is no Keycard took its place",
            |apdu, answer| Some(swapped(apdu, answer, |_| vec![0x6a, 0x82])),
        ),
    ];
    for (what, forge) in swaps {
        SWAPPED.store(false, Ordering::SeqCst);
        let k = first_look(&forged(&addr, forge));
        let identity = k.cards().remove(0).untrusted.expect("refused at first");
        let refusal = k
            .trust_card(TrustRequest {
                reader: None,
                identity: identity.clone(),
            })
            .expect_err(what);
        assert_eq!(refusal.code, ErrorCode::Invalid, "{what}: {refusal:?}");
        assert!(!k.forget_card(&identity).unwrap(), "{what}: no trust kept");
    }
}

#[test]
fn a_card_not_set_up_is_trusted_once_it_proves_its_identity() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    sim::fresh(&addr).expect("a fresh card");
    let its_own = sim::certificate_by(&sim::OTHER_CA_SECRET, &sim::OTHER_IDENTITY_SECRET);
    sim::identify(&addr, &its_own, &sim::OTHER_IDENTITY_SECRET).expect("an identity");
    let k = first_look(&addr);
    let identity = k.cards().remove(0).untrusted.expect("refused at first");
    k.trust_card(TrustRequest {
        reader: None,
        identity,
    })
    .expect("trusted");
    let info = k.cards().remove(0).card.expect("listed once trusted");
    assert!(!info.initialized && info.trusted_by_person, "{info:?}");
    admin(
        &k,
        "initialize",
        serde_json::json!({"newPin":PIN,"puk":PUK}),
    );
    assert_eq!(tries(&k), (Some(3), Some(5)), "set up once trusted");
}

#[test]
fn additional_evm_accounts_use_the_requested_path_and_reject_a_swapped_card() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let mut k = rig(&addr, &Setup::default());
    let first = add(&k, vec![Family::Evm], Chain::Main).remove(0);
    let mut req = add_request(vec![Family::Evm], Chain::Main);
    req.account = 1;
    req.card_id = Some("instance:not-the-selected-card".into());
    assert!(k.add_accounts(req.clone()).is_err());
    req.card_id = None;
    let second = exported(&k, req).unwrap().remove(0);
    assert_ne!(first.id, second.id);
    assert_eq!(second.path.as_deref(), Some("m/44'/60'/0'/0/1"));
    let req = request(&second, Some(PIN));
    let job = k.sign(req.clone()).unwrap();
    assert_eq!(settle(&mut k, &job), JobState::Done);
    let signatures = k.result(&job).unwrap();
    let Payload::Hash { items } = req.payload else {
        panic!("hash request")
    };
    for signature in &signatures {
        verify::check(&second, &items[signature.item], signature).unwrap();
    }
}

#[test]
fn accounts_a_preview_showed_are_kept_from_it_without_the_card() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let mut k = rig(&addr, &Setup::default());
    let mut req = add_request(Vec::new(), Chain::Main);
    req.entries = (0..5).map(|i| entry(Family::Evm, i, None, None)).collect();
    req.preview = true;
    let page = exported(&k, req).unwrap();
    let mut req = add_request(Vec::new(), Chain::Main);
    req.entries = vec![entry(Family::Bitcoin, 2, None, None)];
    req.preview = true;
    let btc = exported(&k, req).unwrap();

    // No PIN: the picks come from the two previews, each with its own name or none.
    let mut keep = add_request(Vec::new(), Chain::Main);
    keep.pin = Secret::default();
    keep.from_preview = true;
    keep.entries = vec![
        entry(Family::Evm, 4, None, Some("Rent")),
        entry(Family::Bitcoin, 2, None, None),
    ];
    let kept = exported(&k, keep.clone()).unwrap();
    assert_eq!(kept[0].id, page[4].id);
    assert_eq!(kept[0].label.as_deref(), Some("Rent"));
    assert_eq!(kept[1].id, btc[0].id);
    assert_eq!(kept[1].label, None);
    assert_eq!(k.accounts().unwrap().len(), 2);

    // Keeping forgets the previews, and an account no preview showed is refused.
    assert!(k.add_accounts(keep).is_err(), "kept twice");
    let mut unseen = add_request(Vec::new(), Chain::Main);
    unseen.from_preview = true;
    unseen.entries = vec![entry(Family::Evm, 9, None, None)];
    assert!(k.add_accounts(unseen).is_err(), "never previewed");
}

#[test]
fn a_preview_keeps_nothing_and_entries_add_each_account_with_its_own_name() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let mut k = rig(&addr, &Setup::default());
    let mut req = add_request(Vec::new(), Chain::Main);
    req.entries = vec![
        entry(Family::Evm, 0, None, None),
        entry(Family::Evm, 3, None, Some("Savings")),
        entry(Family::Bitcoin, 1, Some(Chain::Test), None),
    ];
    req.preview = true;
    let shown = exported(&k, req.clone()).unwrap();
    assert_eq!(shown.len(), 3);
    assert_eq!(shown[1].path.as_deref(), Some("m/44'/60'/0'/0/3"));
    assert_eq!(shown[2].path.as_deref(), Some("m/84'/1'/1'"));
    assert!(k.accounts().unwrap().is_empty(), "a preview keeps nothing");

    req.preview = false;
    let added = exported(&k, req.clone()).unwrap();
    assert_eq!(
        added.iter().map(|a| a.id.clone()).collect::<Vec<_>>(),
        shown.iter().map(|a| a.id.clone()).collect::<Vec<_>>(),
        "the add keeps the accounts the preview showed"
    );
    assert_eq!(added[1].label.as_deref(), Some("Savings"));
    assert_eq!(added[0].label, None);
    assert_eq!(k.accounts().unwrap().len(), 3);

    req.families = vec![Family::Evm];
    assert!(
        k.add_accounts(req.clone()).is_err(),
        "families and entries both"
    );
    req.families.clear();
    req.entries = (0..21).map(|i| entry(Family::Evm, i, None, None)).collect();
    assert!(k.add_accounts(req).is_err(), "more than twenty");
}

#[test]
fn applet_seed_identity_matches_hash_of_full_uncompressed_master_public_key() {
    use bitcoin::hashes::{sha256, Hash};
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let k = rig(&addr, &Setup::default());
    let root = Xpriv::from_str(BIP86_ROOTPRIV)
        .unwrap()
        .private_key
        .public_key(&Secp256k1::new());
    let expected = sha256::Hash::hash(&root.serialize_uncompressed()).to_string();
    assert_eq!(
        k.cards()[0].card.as_ref().unwrap().key_uid.as_deref(),
        Some(expected.as_str())
    );
    assert_eq!(k.card_groups()[0].id, format!("seed:{expected}"));
}

#[test]
fn a_public_offer_signs_through_a_matching_reader_without_importing_it() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let source = rig(&addr, &Setup::default());
    let accounts = add(
        &source,
        vec![Family::Evm, Family::Bitcoin, Family::BitcoinTaproot],
        Chain::Test,
    );
    let offers = source.routing_accounts();
    let mut target = KeycardSigner::new(
        Box::new(Simulator::new(&addr)),
        Store::new(),
        Box::new(Quiet),
    );
    for a in accounts {
        let v = &offers[&a.id];
        let offer = keycard_module::store::Offered {
            account: a.clone(),
            key_uid: v["masterKeyId"].as_str().unwrap().into(),
            key: v["key"].as_str().unwrap().into(),
        };
        let req = request(&a, Some(PIN));
        let Payload::Hash { items } = req.payload.clone() else {
            unreachable!()
        };
        let job = target.sign_offered(req, offer).unwrap();
        assert_eq!(settle(&mut target, &job), JobState::Done);
        for (item, sig) in items.iter().zip(target.result(&job).unwrap()) {
            verify::check(&a, item, &sig).unwrap();
        }
    }
    assert!(
        target.accounts().unwrap().is_empty(),
        "routing must not persist duplicate accounts"
    );
}

// Administration only: these tests never sign and never access a real reader.
fn admin_request(
    k: &KeycardSigner,
    action: &str,
    extra: serde_json::Value,
) -> keycard_module::admin::Request {
    let p = k.cards().into_iter().find(|p| p.card.is_some()).unwrap();
    let c = p.card.unwrap();
    let mut v = serde_json::json!({"action":action,"reader":p.reader,"cardId":c.admin_id,"keyUid":c.key_uid.unwrap_or_default()});
    for (key, value) in extra.as_object().unwrap() {
        v[key] = value.clone();
    }
    serde_json::from_value(v).unwrap()
}
fn admin(k: &KeycardSigner, action: &str, extra: serde_json::Value) -> serde_json::Value {
    k.administer(admin_request(k, action, extra))
        .unwrap_or_else(|e| panic!("{action}: {}", e.message))
}

#[test]
fn administration_v4_lifecycle_and_exact_card_guards() {
    let _turn = turn();
    let Some(addr) = simulator() else { return };
    let mut k = rig(&addr, &Setup::default());
    let offers = add(&k, vec![Family::Evm], Chain::Main);
    k.rename_account(&offers[0].id, "Keep my account name")
        .unwrap();
    assert_eq!(
        admin(&k, "check_identity", serde_json::json!({}))["genuine"],
        true
    );
    let original_uid = k.cards()[0].card.as_ref().unwrap().key_uid.clone();
    let mut stale = admin_request(
        &k,
        "change_pin",
        serde_json::json!({"pin":PIN,"newPin":"234567"}),
    );
    stale.card_id = "another-card".into();
    assert!(k.administer(stale).unwrap_err().message.contains("changed"));
    let mut stale_seed = admin_request(
        &k,
        "factory_reset",
        serde_json::json!({"confirmation":"RESET"}),
    );
    stale_seed.key_uid = "another-seed".into();
    assert!(k
        .administer(stale_seed)
        .unwrap_err()
        .message
        .contains("changed"));
    let s = admin(&k, "status", serde_json::json!({}));
    assert_eq!(s["pinRetries"], 3);
    assert!(k
        .administer(admin_request(&k, "factory_reset", serde_json::json!({})))
        .is_err());
    assert_eq!(k.cards()[0].card.as_ref().unwrap().key_uid, original_uid);
    admin(
        &k,
        "verify_phrase",
        serde_json::json!({"pin":PIN,"phrase":sim::TEST_PHRASE}),
    );
    assert!(
        k.administer(admin_request(
            &k,
            "verify_phrase",
            serde_json::json!({"pin":"987654","phrase":sim::TEST_PHRASE})
        ))
        .is_err(),
        "Alternate wallet shares a master public key but has a different chain code"
    );
    assert!(k
        .administer(admin_request(
            &k,
            "verify_phrase",
            serde_json::json!({"pin":PIN,"phrase":sim::TEST_PHRASE,"passphrase":"different"})
        ))
        .is_err());
    assert!(k
        .administer(admin_request(
            &k,
            "load_phrase",
            serde_json::json!({"pin":PIN,"phrase":sim::TEST_PHRASE,"confirmation":"BACKED UP"})
        ))
        .unwrap_err()
        .message
        .contains("already holds"));
    admin(
        &k,
        "change_pin",
        serde_json::json!({"pin":PIN,"newPin":"234567"}),
    );
    admin(
        &k,
        "change_puk",
        serde_json::json!({"pin":"234567","puk":"876543210987"}),
    );
    admin(
        &k,
        "set_name",
        serde_json::json!({"pin":"234567","text":"Travel card"}),
    );
    let data = admin(&k, "read_data", serde_json::json!({}));
    let meta =
        keycard_rs::Metadata::from_data(&hex::decode(data["data"].as_str().unwrap()).unwrap())
            .unwrap();
    assert_eq!(meta.card_name(), "Travel card");
    admin(
        &k,
        "set_ndef",
        serde_json::json!({"pin":"234567","text":"Public contact"}),
    );
    admin(
        &k,
        "set_ndef",
        serde_json::json!({"pin":"234567","text":""}),
    );
    admin(
        &k,
        "write_data",
        serde_json::json!({"pin":"234567","text":"deadbeef","dataType":2,"confirmation":"WRITE"}),
    );
    assert_eq!(
        admin(&k, "read_data", serde_json::json!({"dataType":2}))["data"],
        "deadbeef"
    );
    admin(
        &k,
        "remove_key",
        serde_json::json!({"pin":"234567","confirmation":"ERASE"}),
    );
    assert!(k.cards()[0].card.as_ref().unwrap().key_uid.is_none());
    let old = k.accounts().unwrap();
    assert_eq!(old[0].label.as_deref(), Some("Keep my account name"));
    assert!(!old[0].available);
    let mut generated = admin(
        &k,
        "generate_phrase",
        serde_json::json!({"pin":"234567","words":24}),
    );
    assert_eq!(
        generated["phrase"]
            .as_str()
            .unwrap()
            .split_whitespace()
            .count(),
        24
    );
    admin(
        &k,
        "load_phrase",
        serde_json::json!({"pin":"234567","phrase":generated["phrase"],"confirmation":"BACKED UP","passphrase":"é"}),
    );
    // Unicode normalization is BIP39 compatible.
    admin(
        &k,
        "verify_phrase",
        serde_json::json!({"pin":"234567","phrase":generated["phrase"],"passphrase":"e\u{301}"}),
    );
    generated = serde_json::Value::Null;
    let _ = generated;
    admin(
        &k,
        "factory_reset",
        serde_json::json!({"confirmation":"RESET"}),
    );
    assert!(!k.cards()[0].card.as_ref().unwrap().initialized);
    admin(
        &k,
        "initialize",
        serde_json::json!({"newPin":PIN,"puk":PUK,"alternatePin":"345678"}),
    );
    assert!(k.cards()[0].card.as_ref().unwrap().initialized);
    admin(
        &k,
        "generate_key",
        serde_json::json!({"pin":PIN,"confirmation":"NO BACKUP"}),
    );
    assert!(k.cards()[0].card.as_ref().unwrap().key_uid.is_some());
    assert_eq!(
        k.accounts().unwrap()[0].label.as_deref(),
        Some("Keep my account name")
    );
}

#[test]
fn administration_v3_pairing_setup_and_recovery() {
    let _turn = turn_v3();
    let Some(addr) = named("KEYCARD_SIMULATOR_V3") else {
        return;
    };
    let k = rig(&addr, &Setup::default());
    admin(
        &k,
        "pair",
        serde_json::json!({"pairingPassword":"KeycardDefaultPairing"}),
    );
    let status = admin(&k, "status", serde_json::json!({}));
    let slot = status["pairingSlot"].as_u64().unwrap();
    admin(
        &k,
        "change_pairing_password",
        serde_json::json!({"pin":PIN,"pairingPassword":"new test password"}),
    );
    admin(&k, "unpair", serde_json::json!({"pin":PIN,"slot":slot}));
    assert!(!k.cards()[0].paired);
    admin(
        &k,
        "pair",
        serde_json::json!({"pairingPassword":"new test password"}),
    );
    for _ in 0..3 {
        assert!(k
            .administer(admin_request(
                &k,
                "change_pin",
                serde_json::json!({"pin":"999999","newPin":"234567"})
            ))
            .is_err());
    }
    admin(
        &k,
        "unblock_pin",
        serde_json::json!({"puk":PUK,"newPin":"234567"}),
    );
    admin(
        &k,
        "verify_phrase",
        serde_json::json!({"pin":"234567","phrase":sim::TEST_PHRASE}),
    );
    admin(
        &k,
        "factory_reset",
        serde_json::json!({"confirmation":"RESET"}),
    );
    assert!(!k.cards()[0].paired);
    admin(
        &k,
        "initialize",
        serde_json::json!({"newPin":PIN,"puk":PUK,"pairingPassword":"fresh test password"}),
    );
    admin(
        &k,
        "pair",
        serde_json::json!({"pairingPassword":"fresh test password"}),
    );
    for words in [12, 15, 18, 21, 24] {
        let result = admin(
            &k,
            "generate_phrase",
            serde_json::json!({"pin":PIN,"words":words}),
        );
        assert_eq!(
            result["phrase"]
                .as_str()
                .unwrap()
                .split_whitespace()
                .count(),
            words
        );
    }
    admin(
        &k,
        "load_phrase",
        serde_json::json!({"pin":PIN,"phrase":sim::TEST_PHRASE,"confirmation":"BACKED UP"}),
    );
    admin(
        &k,
        "verify_phrase",
        serde_json::json!({"pin":PIN,"phrase":sim::TEST_PHRASE}),
    );
}

#[test]
fn default_pairing_waits_for_store_and_survives_restart() {
    let Some(addr) = named("KEYCARD_SIMULATOR_V3") else {
        return;
    };
    let _turn = turn_v3();
    let k = rig(&addr, &Setup::default());
    assert!(!k.cards()[0].paired, "startup must wait for persistence");
    let dir = std::env::temp_dir().join(format!("keycard-default-pairing-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    k.set_store(Store::open(&dir).unwrap());
    assert!(k.cards()[0].paired);
    assert_eq!(
        tries(&k),
        (Some(3), Some(5)),
        "read in the session that paired it"
    );
    let before = admin(&k, "status", serde_json::json!({}))["freePairingSlots"].clone();
    for _ in 0..5 {
        k.refresh();
        assert!(k.cards()[0].paired);
    }
    let got = add(&k, vec![Family::Evm], Chain::Test);
    assert_eq!(
        got.len(),
        1,
        "default pairing opens the account export channel"
    );
    drop(k);
    let k = KeycardSigner::new(
        Box::new(Simulator::new(&addr)),
        Store::new(),
        Box::new(Quiet),
    );
    k.set_store(Store::open(&dir).unwrap());
    assert!(k.cards()[0].paired);
    assert_eq!(tries(&k), (Some(3), Some(5)), "read with the saved pairing");
    let status = admin(&k, "status", serde_json::json!({}));
    assert_eq!(
        status["freePairingSlots"], before,
        "restart must reuse the saved slot"
    );
    admin(
        &k,
        "unpair",
        serde_json::json!({"pin":PIN,"slot":status["pairingSlot"]}),
    );
    for _ in 0..5 {
        k.refresh();
        assert!(!k.cards()[0].paired, "explicit unpair must stay unpaired");
    }
    k.pair(PairRequest {
        reader: None,
        pairing_password: Secret::new("KeycardDefaultPairing"),
    })
    .unwrap();
    assert!(
        k.cards()[0].paired,
        "manual pairing remains available after explicit unpair"
    );
    std::fs::remove_dir_all(dir).unwrap();
}

#[test]
fn custom_pairing_falls_back_without_retries() {
    let Some(addr) = named("KEYCARD_SIMULATOR_V3") else {
        return;
    };
    let _turn = turn_v3();
    let k = rig(
        &addr,
        &Setup {
            pairing_password: "custom pairing password".into(),
            ..Setup::default()
        },
    );
    k.set_store(Store::new());
    assert!(!k.cards()[0].paired);
    // Another host changes the password to the default after our failed attempt. This
    // host must still wait for manual pairing, even though another attempt would work.
    let other = KeycardSigner::new(
        Box::new(Simulator::new(&addr)),
        Store::new(),
        Box::new(Quiet),
    );
    other
        .pair(PairRequest {
            reader: None,
            pairing_password: Secret::new("custom pairing password"),
        })
        .unwrap();
    admin(
        &other,
        "change_pairing_password",
        serde_json::json!({"pin":PIN,"pairingPassword":"KeycardDefaultPairing"}),
    );
    drop(other);
    for _ in 0..5 {
        k.refresh();
        assert!(
            !k.cards()[0].paired,
            "do not retry the default during polling"
        );
    }
    k.pair(PairRequest {
        reader: None,
        pairing_password: Secret::new("KeycardDefaultPairing"),
    })
    .unwrap();
    assert!(k.cards()[0].paired);
    assert_eq!(add(&k, vec![Family::Evm], Chain::Test).len(), 1);
}

#[test]
fn default_pairing_skips_v4_and_uninitialized_cards() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let k = rig(&addr, &Setup::default());
    k.set_store(Store::new());
    assert!(!k.cards()[0].paired);
    assert_eq!(add(&k, vec![Family::Evm], Chain::Test).len(), 1);
    admin(
        &k,
        "factory_reset",
        serde_json::json!({"confirmation":"RESET"}),
    );
    assert!(!k.cards()[0].card.as_ref().unwrap().initialized);
    assert!(k.cards()[0].error.is_none());
}

#[test]
fn v3_setup_without_custom_password_pairs_automatically() {
    let Some(addr) = named("KEYCARD_SIMULATOR_V3") else {
        return;
    };
    let _turn = turn_v3();
    let k = rig(&addr, &Setup::default());
    admin(
        &k,
        "factory_reset",
        serde_json::json!({"confirmation":"RESET"}),
    );
    k.set_store(Store::new());
    assert!(!k.cards()[0].paired);
    admin(
        &k,
        "initialize",
        serde_json::json!({"newPin":PIN,"puk":PUK}),
    );
    assert!(
        k.cards()[0].paired,
        "default setup should pair without another prompt"
    );
    admin(&k, "status", serde_json::json!({}));
}

#[test]
fn the_card_gives_its_phrases_unlock_key_after_its_pin_and_only_for_its_seed() {
    let Some(addr) = simulator() else { return };
    let _turn = turn();
    let mut k = rig(&addr, &Setup::default());
    let added = add(&k, vec![Family::Evm], Chain::Test);
    let seed = added[0].seed.clone().expect("the account names its seed");
    assert_eq!(
        k.accounts().unwrap()[0].seed.as_deref(),
        Some(seed.as_str())
    );

    // The phrase's own key at m/1280263247'/n', as any other holder of it gives.
    let secp = Secp256k1::new();
    let phrase = bip39::Mnemonic::parse(sim::TEST_PHRASE).unwrap();
    let master = Xpriv::new_master(bitcoin::NetworkKind::Test, &phrase.to_seed("")).unwrap();
    let want = |n: u32| {
        let path = DerivationPath::from_str(&format!("m/1280263247'/{n}'")).unwrap();
        hex::encode(
            Xpub::from_priv(&secp, &master.derive_priv(&secp, &path).unwrap())
                .public_key
                .serialize(),
        )
    };
    let key = |k: &mut KeycardSigner,
               seed: &str,
               n: u32,
               pin: Option<&str>|
     -> Result<String, ErrorCode> {
        let job = k
            .unlock_key(UnlockKeyRequest {
                seed: seed.into(),
                index: n,
                secret: pin.map(Secret::new),
            })
            .map_err(|e| e.code)?;
        for _ in 0..100 {
            let st = k.unlock_key_status(&job).unwrap();
            if st.state.is_final() {
                return match st.state {
                    JobState::Done => {
                        Ok(k.unlock_key_result(&job).unwrap().key.expose().to_string())
                    }
                    _ => Err(st.error.map(|e| e.code).unwrap_or(ErrorCode::Internal)),
                };
            }
            std::thread::sleep(Duration::from_millis(100));
        }
        panic!("the unlock key never came");
    };
    assert_eq!(key(&mut k, &seed, 0, Some(PIN)).unwrap(), want(0));
    assert_eq!(key(&mut k, &seed, 1, Some(PIN)).unwrap(), want(1));
    assert_eq!(
        key(&mut k, &seed, 0, Some("654321")).unwrap_err(),
        ErrorCode::WrongSecret
    );
    assert_eq!(key(&mut k, &seed, 0, None).unwrap_err(), ErrorCode::Locked);
    assert_eq!(
        key(&mut k, &"00".repeat(32), 0, Some(PIN)).unwrap_err(),
        ErrorCode::WrongSeed
    );
}
