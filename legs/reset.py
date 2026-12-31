# Each leg: id, file, old, new, target, case, rule.
# The reset fixes (#687 review, 31 Dec), on top of #707.
AS="dnas/requests_and_offers/zomes/integrity/administration/src/status.rs"
AL="dnas/requests_and_offers/zomes/integrity/administration/src/lib.rs"
ST="dnas/requests_and_offers/zomes/coordinator/administration/src/status.rs"
LR="link_rules"
CHAIN="a_status_is_read_from_its_own_chain_and_its_links_stay"
SECOND="a_second_status_chain_does_not_escape_a_suspension"
G="grants"
SEAT="the_first_administrator_seat_never_reopens"
PG="administration_progenitor"
SEATED="the_first_administrator_is_accepted_when_seated"
REINSTATE="a_suspended_administrator_cannot_reinstate_themselves"
GR="dnas/requests_and_offers/zomes/coordinator/administration/src/grants.rs"
STL="dnas/requests_and_offers/zomes/integrity/service_types/src/links.rs"
MEL="dnas/requests_and_offers/zomes/integrity/mediums_of_exchange/src/links.rs"
UG="dnas/requests_and_offers/utils/src/grants.rs"
CATALOGUE="a_catalogue_item_changes_only_by_a_revision_that_counts"
LEGS=[
 ("r-status-chain",AS,
  '  let verdict = utils::listing_authority::check_update_link(&base_address, &target_address, "StatusUpdates", "a status")?;',
  "  let verdict = ValidateCallbackResult::Valid;",
  LR,CHAIN,"a StatusUpdates link points at a revision of the chain it starts at"),
 ("r-status-newest-revision",ST,
  "  revisions.sort_by_key(|record| std::cmp::Reverse(record.action().timestamp()));",
  "  let link_type_filter = LinkTypes::StatusUpdates.try_into_filter().map_err(|e| CommonError::LinkError(e.to_string()))?;\n  let links = get_links(LinkQuery::new(root.clone(), link_type_filter), GetStrategy::Network)?;\n  let linked_at = |hash: &ActionHash| links.iter().filter(|l| l.target == hash.clone().into()).map(|l| l.timestamp).max();\n  revisions.sort_by_key(|record| std::cmp::Reverse(linked_at(record.action_address())));",
  G,SEAT,"a status is its newest revision by when it was written, not the newest link"),
 ("r-status-root-earliest",ST,
  "  roots.sort_by_key(|(at, _, _)| *at);",
  "  roots.sort_by_key(|(at, _, _)| std::cmp::Reverse(*at));",
  LR,SECOND,"an entity's status chain is the first one written for it"),
 ("r-entity-status-tombstone",AL,
  '      LinkTypes::EntityStatus => invalid(StatusValidationError::IndexTombstoneRefused("EntityStatus".into())),\n',
  "",LR,CHAIN,"EntityStatus links are never tombstoned"),
 ("r-accepted-tombstone",AL,
  '      LinkTypes::AcceptedEntity => invalid(StatusValidationError::IndexTombstoneRefused("AcceptedEntity".into())),\n',
  "",LR,CHAIN,"AcceptedEntity links are never tombstoned"),
 ("r-all-statuses-tombstone",AL,
  '      LinkTypes::AllStatuses => invalid(StatusValidationError::IndexTombstoneRefused("AllStatuses".into())),\n',
  "",LR,CHAIN,"AllStatuses links are never tombstoned"),
 ("r-entity-status-root",AS,
  "    return invalid(StatusValidationError::EntityStatusLinkNotRoot);",
  "    return Ok(ValidateCallbackResult::Valid);",
  G,SEAT,"an EntityStatus link points at a status's first record"),
 ("r-entity-status-entity",AS,
  "    return invalid(StatusValidationError::EntityStatusLinkOtherEntity);",
  "    return Ok(ValidateCallbackResult::Valid);",
  LR,SECOND,"an EntityStatus link starts at the record its status names"),
 ("r-all-statuses-target",AS,
  "  if !is_status || !matches!(record.action().data, ActionData::Create(_)) {",
  "  if !is_status {",
  G,SEAT,"an AllStatuses link points at a status's first record, not a revision"),
 ("r-all-statuses-is-status",AS,
  "  if !is_status || !matches!(record.action().data, ActionData::Create(_)) {",
  "  if !matches!(record.action().data, ActionData::Create(_)) {",
  LR,SECOND,"an AllStatuses link points at a status"),
 ("r-status-link-author",AS,
  "  if must_get_valid_record(target)?.action().author() != action.author() {",
  "  if false {",
  LR,CHAIN,"a StatusUpdates link is written by the revision's author"),
 ("r-accepted-target",AS,
  "  if !matches!(record.action().data, ActionData::Create(_)) || record.entry().as_option().is_none() {",
  "  if false {",
  G,SEAT,"an AcceptedEntity link points at an entity's original record"),
 ("r-revision-counts",ST,
  "  crate::grants::counted_at(grant, author, just_before)\n}",
  "  let _ = (grant, author, just_before);\n  Ok(true)\n}",
  LR,REINSTATE,"a status revision counts only if its author counted just before writing it"),
 ("r-first-decision-only",ST,
  "      seat = Some(record.action_address().clone());\n      break;",
  "      seat = Some(record.action_address().clone());",
  G,SEAT,"only the earliest root-grant self-acceptance on a profile counts without standing"),
 ("r-seats-itself",ST,
  "  if is_seat {\n    return Ok(true);\n  }",
  "  if false {\n    return Ok(true);\n  }",
  PG,SEATED,"the network's first administrator is accepted when seated"),
 ("r-service-type-chain",STL,
  '      ValidateCallbackResult::Valid => utils::listing_authority::check_update_link(base, target, "ServiceTypeUpdates", "a service type"),',
  "      ValidateCallbackResult::Valid => Ok(ValidateCallbackResult::Valid),",
  LR,CATALOGUE,"a ServiceTypeUpdates link points at a revision of that service type"),
 ("r-medium-chain",MEL,
  '      ValidateCallbackResult::Valid => utils::listing_authority::check_update_link(base, target, "MediumOfExchangeUpdates", "a medium of exchange"),',
  "      ValidateCallbackResult::Valid => Ok(ValidateCallbackResult::Valid),",
  LR,CATALOGUE,"a MediumOfExchangeUpdates link points at a revision of that medium"),
 ("r-catalogue-counted",UG,
  "    if author_counted_at(&grant, record.action().author(), just_before)? {",
  "    if { let _ = (&grant, just_before); true } {",
  LR,CATALOGUE,"a catalogue revision is read only if its author counted when writing it"),
]
