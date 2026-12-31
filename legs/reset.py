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
GR="dnas/requests_and_offers/zomes/coordinator/administration/src/grants.rs"
STL="dnas/requests_and_offers/zomes/integrity/service_types/src/links.rs"
MEL="dnas/requests_and_offers/zomes/integrity/mediums_of_exchange/src/links.rs"
UG="dnas/requests_and_offers/utils/src/grants.rs"
CATALOGUE="a_catalogue_item_changes_only_by_a_revision_that_counts"
REINSTATE="a_suspended_administrator_cannot_reinstate_themselves"
OWN_APP="an_administrator_cannot_suspend_their_own_profile_for_a_while"
EXI="dnas/requests_and_offers/zomes/integrity/exchanges/src/lib.rs"
EXC="dnas/requests_and_offers/zomes/coordinator/exchanges/src/exchange.rs"
EXA="exchanges_attacks"
EX="exchanges"
MEDIUM_CASES="an_agreements_medium_and_return_are_checked_past_the_coordinator"
RENAMED="a_renamed_medium_is_proposed_under_its_new_name"
LISTING_MOVED="a_proposal_is_accepted_only_on_the_listing_it_was_made_against"
RETITLED="a_retitled_return_offer_is_named_by_its_new_title"
LEGS=[
 ("r-status-chain",AS,
  '  let verdict = utils::listing_authority::check_update_link(&base_address, &target_address, "StatusUpdates", "a status")?;',
  "  let verdict = ValidateCallbackResult::Valid;",
  LR,CHAIN,"a StatusUpdates link points at a revision of the chain it starts at"),
 ("r-status-newest-revision",ST,
  "  let revisions = get_all_revisions_for_status(original_action_hash.clone())?;\n  match revisions.into_iter().max_by_key(|record| record.action().timestamp()) {",
  "  let link_type_filter = LinkTypes::StatusUpdates.try_into_filter().map_err(|e| CommonError::LinkError(e.to_string()))?;\n  let newest = get_links(LinkQuery::new(original_action_hash.clone(), link_type_filter), GetStrategy::Network)?.into_iter().max_by_key(|link| link.timestamp).and_then(|link| link.target.into_action_hash());\n  match newest.map(|hash| get(hash, GetOptions::default())).transpose()?.flatten() {",
  G,SEAT,"a status is its newest revision by when it was written, not the newest link"),
 ("r-status-root-earliest",ST,
  "  Ok(roots.into_iter().min_by_key(|(at, _)| *at).map(|(_, hash)| hash))",
  "  Ok(roots.into_iter().max_by_key(|(at, _)| *at).map(|(_, hash)| hash))",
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
 ("r-own-profile-validation",AS,
  "      if !on_root {\n        return invalid(StatusValidationError::OwnProfileRaised);",
  "      if false && !on_root {\n        return invalid(StatusValidationError::OwnProfileRaised);",
  LR,REINSTATE,"nobody accepts their own profile, except the first administrator on the root grant"),
 ("r-own-profile-app",ST,
  "    && !utils::grants::is_root_grant(&authority)?\n  {",
  "    && !utils::grants::is_root_grant(&authority)?\n    && false\n  {",
  LR,OWN_APP,"the app refuses raising one's own profile before writing"),
 ("r-medium-label",EXI,
  "  if name.name != agreement.medium {",
  "  if false && name.name != agreement.medium {",
  EXA,MEDIUM_CASES,"an agreement's medium label is the name of the medium revision it names"),
 ("r-medium-revision-chain",EXI,
  "  if !is_revision_of(&agreement.medium_revision, &agreement.medium_hash)? {",
  "  if false && !is_revision_of(&agreement.medium_revision, &agreement.medium_hash)? {",
  EXA,MEDIUM_CASES,"an agreement's medium revision is a revision of its medium"),
 ("r-offer-revision-chain",EXI,
  "      if !is_revision_of(&agreement.reciprocal_offer_revision, offer_hash)? {",
  "      if false && !is_revision_of(&agreement.reciprocal_offer_revision, offer_hash)? {",
  EXA,MEDIUM_CASES,"a service return's offer revision is a revision of its offer"),
 ("r-listing-revision-chain",EXI,
  "  if !is_revision_of(&agreement.listing_revision, &agreement.listing)? {",
  "  if false && !is_revision_of(&agreement.listing_revision, &agreement.listing)? {",
  EXA,MEDIUM_CASES,"an agreement's listing revision is a revision of its listing"),
 ("r-medium-renamed",EXC,
  "  if latest_name.as_deref() != Some(input.medium.as_str()) {",
  "  if false && latest_name.as_deref() != Some(input.medium.as_str()) {",
  EX,RENAMED,"a proposal's label is the medium's latest name"),
 ("r-terms-moved",EXC,
  "    refuse_if_terms_moved(&agreement)?;",
  "    let _ = &agreement;",
  EX,LISTING_MOVED,"an agreement is accepted only on the listing it was made against"),
 ("r-offer-revision-recorded",EXC,
  "      let revision = beyond_original(&offer, Some(latest));",
  "      let revision = { let _ = latest; None };",
  EX,RETITLED,"a service return names the revision its title comes from"),
 ("r-counter-terms-moved",EXC,
  "  refuse_if_terms_moved(&countered)?;",
  "  let _ = &countered;",
  EX,LISTING_MOVED,"a counter is refused on terms that moved"),
 ("r-revised-flag",EXC,
  "  let revised = matches!(status, ExchangeStatus::Proposed) && terms_moved(&agreement)?.is_some();",
  "  let revised = false;",
  EX,LISTING_MOVED,"an open proposal on changed terms reads as revised"),
]
