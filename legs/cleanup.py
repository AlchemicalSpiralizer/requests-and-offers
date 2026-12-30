# Each leg: id, file, old, new, target, case, rule.
ML="dnas/requests_and_offers/zomes/coordinator/messaging/src/lib.rs"
LEGS=[
 ("cl-nudge-not-extern",ML,"pub fn send_nudge(input: SendNudgeInput) -> ExternResult<()> {","#[hdk_extern]\npub fn send_nudge(input: SendNudgeInput) -> ExternResult<()> {","messaging_inbox","no_client_can_send_a_nudge_directly","no client can send a nudge directly"),
]
