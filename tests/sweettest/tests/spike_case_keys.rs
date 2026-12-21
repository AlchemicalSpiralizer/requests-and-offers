//! SPIKE, not for merging (stewarding step 4c-0, 21 December 2026).
//!
//! A case's content sealed once, its key wrapped for each recipient under BOTH a
//! post-quantum ML-KEM-768 secret and a classical X25519 box. Each agent's X25519 key
//! lives in its own Lair; everything runs in its own cell. Red legs: either half alone
//! does not open a wrap, and a tampered wrap does not open.

use holochain::prelude::*;
use holochain::sweettest::*;
use requests_and_offers_sweettest::common::*;
use serde::{Deserialize, Serialize};
use std::time::Instant;

#[derive(Serialize, Deserialize, Debug, Clone)]
struct SpikeKeys {
    x25519: X25519PubKey,
    ek: Vec<u8>,
    dk: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct Recipient {
    x25519: X25519PubKey,
    ek: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct Wrap {
    recipient_x25519: X25519PubKey,
    sender_x25519: X25519PubKey,
    kem_ciphertext: Vec<u8>,
    boxed_secret: XSalsa20Poly1305EncryptedData,
    nonce: Vec<u8>,
    wrapped_key: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug, Clone)]
struct Sealed {
    nonce: Vec<u8>,
    ciphertext: Vec<u8>,
    wraps: Vec<Wrap>,
}

#[derive(Serialize, Deserialize, Debug)]
struct SealInput {
    content: Vec<u8>,
    me_x25519: X25519PubKey,
    recipients: Vec<Recipient>,
}

#[derive(Serialize, Deserialize, Debug)]
struct OpenInput {
    sealed: Sealed,
    my_x25519: X25519PubKey,
    dk: Vec<u8>,
}

#[derive(Serialize, Deserialize, Debug)]
struct RewrapInput {
    sealed: Sealed,
    my_x25519: X25519PubKey,
    dk: Vec<u8>,
    to: Recipient,
}

fn recipient(k: &SpikeKeys) -> Recipient {
    Recipient { x25519: k.x25519.clone(), ek: k.ek.clone() }
}

fn serialized_len<T: Serialize + std::fmt::Debug>(v: &T) -> usize {
    holochain_serialized_bytes::encode(v).expect("encode").len()
}

#[tokio::test(flavor = "multi_thread")]
async fn a_case_key_wrapped_post_quantum_and_classical_opens_only_with_both() {
    let (conductors, alice, bob, carol) = setup_three_agents().await;
    let admin = |cell: &SweetCell| cell.zome("administration");

    let a: SpikeKeys = conductors[0].call(&admin(&alice), "spike_keys", ()).await;
    let b: SpikeKeys = conductors[1].call(&admin(&bob), "spike_keys", ()).await;
    let c: SpikeKeys = conductors[2].call(&admin(&carol), "spike_keys", ()).await;
    println!("SIZES ml-kem public key {} B, private key {} B", a.ek.len(), a.dk.len());

    // 20 KB: five times Lair's per-call cap, encrypted once in the zome.
    let content: Vec<u8> = (0..20_000u32).map(|i| (i % 251) as u8).collect();

    let started = Instant::now();
    let sealed: Sealed = conductors[0]
        .call(
            &admin(&alice),
            "spike_seal",
            SealInput { content: content.clone(), me_x25519: a.x25519.clone(), recipients: vec![recipient(&b)] },
        )
        .await;
    println!("TIME seal 20 KB for one recipient {:?}", started.elapsed());
    println!(
        "SIZES content {} B, ciphertext {} B, one wrap {} B (kem ciphertext {} B)",
        content.len(),
        sealed.ciphertext.len(),
        serialized_len(&sealed.wraps[0]),
        sealed.wraps[0].kem_ciphertext.len()
    );

    // Bob opens it.
    let started = Instant::now();
    let opened: Vec<u8> = conductors[1]
        .call(&admin(&bob), "spike_open", OpenInput { sealed: sealed.clone(), my_x25519: b.x25519.clone(), dk: b.dk.clone() })
        .await;
    println!("TIME open {:?}", started.elapsed());
    assert_eq!(opened, content, "bob reads the content");

    // Carol has no wrap yet.
    let none = conductors[2]
        .call_fallible::<_, Vec<u8>>(&admin(&carol), "spike_open", OpenInput { sealed: sealed.clone(), my_x25519: c.x25519.clone(), dk: c.dk.clone() })
        .await;
    assert!(format!("{none:?}").contains("no wrap for me"), "carol cannot open before a wrap: {none:?}");

    // Bob re-wraps the key for Carol without re-encrypting the content.
    let rewrapped: Sealed = conductors[1]
        .call(
            &admin(&bob),
            "spike_rewrap",
            RewrapInput { sealed: sealed.clone(), my_x25519: b.x25519.clone(), dk: b.dk.clone(), to: recipient(&c) },
        )
        .await;
    assert_eq!(rewrapped.ciphertext, sealed.ciphertext, "the content was not re-encrypted");
    let opened: Vec<u8> = conductors[2]
        .call(&admin(&carol), "spike_open", OpenInput { sealed: rewrapped.clone(), my_x25519: c.x25519.clone(), dk: c.dk.clone() })
        .await;
    assert_eq!(opened, content, "carol reads the content after the re-wrap");

    // RED: Bob's classical key with Carol's ML-KEM key (the wrong post-quantum half).
    let wrong_kem = conductors[1]
        .call_fallible::<_, Vec<u8>>(&admin(&bob), "spike_open", OpenInput { sealed: sealed.clone(), my_x25519: b.x25519.clone(), dk: c.dk.clone() })
        .await;
    assert!(format!("{wrong_kem:?}").contains("decrypt failed"), "the right box with the wrong ML-KEM key fails: {wrong_kem:?}");

    // RED: Carol's own Lair opening Bob's wrap, given Bob's ML-KEM key (the wrong classical half).
    let mut bobs_wrap_for_carol = sealed.clone();
    bobs_wrap_for_carol.wraps[0].recipient_x25519 = c.x25519.clone();
    let wrong_box = conductors[2]
        .call_fallible::<_, Vec<u8>>(&admin(&carol), "spike_open", OpenInput { sealed: bobs_wrap_for_carol, my_x25519: c.x25519.clone(), dk: b.dk.clone() })
        .await;
    println!("RED wrong classical half: {wrong_box:?}");
    assert!(
        wrong_box.is_err() && !format!("{wrong_box:?}").contains("no wrap for me"),
        "the right ML-KEM key with the wrong box fails: {wrong_box:?}"
    );

    // RED: a tampered post-quantum ciphertext.
    let mut tampered = sealed.clone();
    tampered.wraps[0].kem_ciphertext[0] ^= 0x01;
    let bad = conductors[1]
        .call_fallible::<_, Vec<u8>>(&admin(&bob), "spike_open", OpenInput { sealed: tampered, my_x25519: b.x25519.clone(), dk: b.dk.clone() })
        .await;
    assert!(format!("{bad:?}").contains("decrypt failed"), "a tampered wrap fails: {bad:?}");

    // RED: tampered content.
    let mut tampered = sealed.clone();
    tampered.ciphertext[0] ^= 0x01;
    let bad = conductors[1]
        .call_fallible::<_, Vec<u8>>(&admin(&bob), "spike_open", OpenInput { sealed: tampered, my_x25519: b.x25519.clone(), dk: b.dk.clone() })
        .await;
    assert!(format!("{bad:?}").contains("decrypt failed"), "tampered content fails: {bad:?}");

    // Five recipients: the cost per steward device.
    let started = Instant::now();
    let five: Sealed = conductors[0]
        .call(
            &admin(&alice),
            "spike_seal",
            SealInput {
                content: content.clone(),
                me_x25519: a.x25519.clone(),
                recipients: vec![recipient(&a), recipient(&b), recipient(&c), recipient(&b), recipient(&c)],
            },
        )
        .await;
    println!(
        "TIME seal for five {:?}; SIZES five wraps {} B in all",
        started.elapsed(),
        five.wraps.iter().map(serialized_len).sum::<usize>()
    );
}
