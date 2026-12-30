# Each leg: id, file, old, new, target, case, rule.
OO="dnas/requests_and_offers/zomes/integrity/users_organizations/src/organization.rs"
AS="dnas/requests_and_offers/zomes/integrity/administration/src/status.rs"
AG="dnas/requests_and_offers/zomes/coordinator/administration/src/grants.rs"
AC="dnas/requests_and_offers/zomes/coordinator/administration/src/invitations.rs"
AD="dnas/requests_and_offers/zomes/coordinator/administration/src/administration.rs"
ST="dnas/requests_and_offers/zomes/coordinator/administration/src/status.rs"
UOC="dnas/requests_and_offers/zomes/coordinator/users_organizations/src/organization.rs"
LA="dnas/requests_and_offers/utils/src/listing_authority.rs"
G="grants"; LO="listings_for_organisations"; PG="administration_progenitor"
RECORDS="organisation_and_status_records_are_checked_past_the_app"
CLOSE="coordinators_close_their_organisation_and_an_administrator_reopens_it"
CO="dnas/requests_and_offers/zomes/coordinator/offers/src/offer.rs"
CST="dnas/requests_and_offers/zomes/coordinator/service_types/src/service_type.rs"
XC="dnas/requests_and_offers/zomes/coordinator/exchanges/src/exchange.rs"
OUT_LISTS="a_suspended_organisations_listings_leave_the_lists_until_it_is_reinstated"
OUT_REMOVE="while_an_organisation_is_suspended_its_listings_can_only_be_removed"
OUT_POST="no_listing_is_posted_for_a_suspended_organisation"
OUT_PAGES="a_closed_organisations_listings_show_only_to_its_people"
OUT_USUAL="administrators_act_as_usual_and_nothing_new_is_agreed_while_suspended"
CREATOR_GRANT="a_poster_changes_their_listing_with_no_grant_or_their_moderation_grant"
RESTORE_COUNTS="a_restore_that_does_not_count_leaves_the_removal_standing"
CR_="dnas/requests_and_offers/zomes/coordinator/requests/src/request.rs"
CM="dnas/requests_and_offers/zomes/coordinator/mediums_of_exchange/src/medium_of_exchange.rs"
LEGS=[
 # 4a: the organisation's name
 ("s4-name-fixed",OO,"  if replaced.is_some_and(|r| r.name != name) {","  if false {","organizations","basic_organization_operations","an organisation's name never changes"),
 ("s4-name-empty",OO,"  if organization.name.trim().is_empty() {","  if false {",G,RECORDS,"an organisation needs a name"),
 # 4d: a status names its entity; closing
 ("s4-entity-missing",AS,"  let Some(entity) = status.entity.clone() else {\n    return invalid(StatusValidationError::EntityMissing);\n  };","  let Some(entity) = status.entity.clone() else {\n    return Ok(ValidateCallbackResult::Valid);\n  };",G,RECORDS,"a status names the record it belongs to"),
 ("s4-entity-changed",AS,"    if replaced.entity.as_ref() != Some(&entity) {","    if false {",G,RECORDS,"a status keeps the record it belongs to"),
 ("s4-pending-own",AS,"    if must_get_valid_record(entity)?.action().author() != author {","    if false {",G,RECORDS,"an entity's first status is written by its author"),
 ("s4-close-dissolve",AS,"      && check_act(&status.grant, author, &Ability::Dissolve, &Some(entity.clone()))?.is_ok()","      && true",G,CLOSE,"a coordinator closes only an organisation they hold Dissolve for"),
 ("s4-close-from-accepted",AS,"      && replaced.status_type == \"accepted\"","      && true",G,CLOSE,"a coordinator closes only an accepted organisation"),
 ("s4-already-closed",ST,"    Some(\"archived\") => return Err(StatusError::AlreadyClosed.into()),\n","",G,CLOSE,"closing a closed organisation says it is already closed"),
 # Read side: who counts (ruling 59)
 ("s4-counting-holder",AG,"  if grants.is_empty() || !holder_accepted(agent)? {","  if grants.is_empty() {",G,"a_suspended_coordinator_cannot_act_and_reinstatement_restores_them","a grant counts only while its holder is accepted"),
 ("s4-counting-org",AG,"          let accepted = entity_accepted(\"organizations\", organisation)?;","          let accepted = true;",G,"a_closed_organisations_coordinators_cannot_act_and_an_administrator_can","an organisation's grants count only while it is accepted"),
 ("s4-roster-holder",AG,"crate::invitations::accepted_in_time(&hash, &grant)? && holder_accepted(&grant.holder)? {","crate::invitations::accepted_in_time(&hash, &grant)? {",G,"an_administrator_who_suspended_the_other_cannot_then_step_down","the administrators roster leaves out a suspended holder"),
 ("s4-last-admin",ST,"    if !live.is_empty() && live.iter().all(|holder| agents.contains(holder)) {","    if false {",PG,"the_last_administrator_cannot_be_rejected_or_suspended","the last administrator cannot be rejected or suspended"),
 ("s4-first-admin-accepted",AD,"    accept_own_profile(&input.entity_original_action_hash.0, grant)?;","    let _ = grant;",PG,"the_first_administrator_is_accepted_when_seated","the first administrator is accepted when seated"),
 ("s4-seat-ever-had",AG,"pub fn is_there_an_administrator(_: ()) -> ExternResult<bool> {\n  ever_had_an_administrator()","pub fn is_there_an_administrator(_: ()) -> ExternResult<bool> {\n  Ok(!live_administrators()?.is_empty())",G,"the_first_administrator_seat_never_reopens","the first-administrator seat never reopens"),
 # Read side: acts count only if their author counted then (ruling 61)
 ("s4-inviter-standing",AC,"  } else {\n    crate::grants::in_standing_at(&grant, at)?\n  };","  } else {\n    let _ = &grant;\n    true\n  };",G,"an_invitation_from_a_suspended_coordinator_confers_nothing","an invitation counts only if its inviter was in standing"),
 ("s4-org-revision-counted",UOC,"    if revision_counted(&original_action_hash, creator.as_ref(), &record)? {","    if true {",G,"an_edit_written_after_closing_is_not_shown","an organisation shows only revisions whose author counted"),
 ("s4-listing-revision-counts",LA,"    if revision_counts(creator.as_ref(), &hash)? {\n      return Ok(hash);","    if true {\n      return Ok(hash);",LO,"an_edit_by_a_suspended_author_is_not_shown","a listing shows only revisions whose author counted"),
 # An administrator leaves only by remove_administrator
 ("s4-admin-leaves-revoke-role",AG,"  if is_network_admin_grant(&grant) {\n    return Err(AdministrationError::AdminLeavesByRemoval.into());\n  }\n  revoke_grant(input)","  let _ = &grant;\n  revoke_grant(input)",G,"the_last_administrator_is_counted_from_the_grants","revoke_role refuses an admin network grant"),
 ("s4-admin-leaves-revoke-roles-of",AG,"  if input.role == Role::Admin && input.scope.is_none() {\n    return Err(AdministrationError::AdminLeavesByRemoval.into());\n  }","",G,"the_last_administrator_is_counted_from_the_grants","revoke_roles_of refuses an admin network grant"),
 # An organisation that is out: its listings leave the lists and can only be removed
 ("s4-out-active-list",CO,"  Ok(utils::listing_authority::keep_public(\n    get_latest_offer_records(links)?\n      .into_iter()\n      .filter(|record| {\n        let offer: Option<Offer>","  Ok(std::convert::identity(\n    get_latest_offer_records(links)?\n      .into_iter()\n      .filter(|record| {\n        let offer: Option<Offer>",LO,OUT_LISTS,"a suspended organisation's listings leave the active list"),
 ("s4-out-catalogue",CST,"  Ok(utils::listing_authority::keep_public(kept))","  Ok(kept)",LO,OUT_LISTS,"and its service type's list"),
 ("s4-out-no-interest",XC,"  if !utils::listing_authority::revision_shown_publicly(listing)? {","  if false {",LO,OUT_LISTS,"and take no new interest"),
 ("s4-out-removal-grant",LA,"    Some(grant) if removal => crate::grants::author_counted_for_removal_at(&grant, author, at),\n","",LO,OUT_REMOVE,"a coordinator's removal counts while the organisation is out"),
 ("s4-out-removal-creator",LA,"        Some(_) if removal => Ok(true),\n","",LO,OUT_REMOVE,"the poster's removal counts while the organisation is out"),
 ("s4-out-removal-app",CO,"      can_i_to_remove(Ability::ManageListings, Some(org.clone()))?","      can_i(Ability::ManageListings, Some(org.clone()))?",LO,OUT_REMOVE,"the app lets a coordinator remove while the organisation is out"),
 ("s4-out-no-edit",CO,"  updated_offer.status_reason = current_offer.status_reason.clone();\n  refuse_while_organisation_out(&current_offer.organization, false)?;","  updated_offer.status_reason = current_offer.status_reason.clone();",LO,OUT_REMOVE,"no edit while the organisation is out"),
 ("s4-out-no-restore",CO,"  if from_removed {\n    refuse_while_organisation_out(&current.organization, false)?;\n  }\n","",LO,OUT_REMOVE,"no restore by its people while the organisation is out"),
 ("s4-out-no-post",CO,"  refuse_while_organisation_out(&organization, true)?;\n","",LO,OUT_POST,"no listing posted while the organisation is out"),
 ("s4-out-posted-while-out",LA,"fn posted_while_accepted(root: &Record, organisation: &ActionHash) -> ExternResult<bool> {\n  crate::grants::accepted_then(\"organizations\", organisation, root.action().timestamp())\n}","fn posted_while_accepted(root: &Record, organisation: &ActionHash) -> ExternResult<bool> {\n  let _ = (root, organisation);\n  Ok(true)\n}",LO,OUT_POST,"a listing posted while the organisation was out is never shown"),
 ("s4-out-archived-list",CO,"  Ok(utils::listing_authority::keep_public(\n    get_latest_offer_records(links)?\n      .into_iter()\n      .filter(|record| {\n        let listing: Option<Offer>","  Ok(std::convert::identity(\n    get_latest_offer_records(links)?\n      .into_iter()\n      .filter(|record| {\n        let listing: Option<Offer>",LO,OUT_LISTS,"and the archived list"),
 ("s4-out-requests-list",CR_,"  Ok(utils::listing_authority::keep_public(\n    get_latest_request_records(links)?\n      .into_iter()\n      .filter(|record| {\n        let request: Option<Request>","  Ok(std::convert::identity(\n    get_latest_request_records(links)?\n      .into_iter()\n      .filter(|record| {\n        let request: Option<Request>",LO,OUT_LISTS,"and the active requests"),
 ("s4-out-medium-list",CM,"  Ok(utils::listing_authority::keep_public(kept))","  Ok(kept)",LO,OUT_LISTS,"and a medium's list"),
 ("s4-out-profile-others",LA,"  if viewer_is_owner {\n    records\n  } else {\n    keep_public(records)\n  }","  let _ = viewer_is_owner;\n  records",LO,OUT_PAGES,"others do not see an out organisation's listing on a profile"),
 ("s4-out-profile-owner",LA,"  if viewer_is_owner {\n    records\n  } else {\n    keep_public(records)\n  }","  let _ = viewer_is_owner;\n  keep_public(records)",LO,OUT_PAGES,"the poster still sees it in My Listings"),
 ("s4-out-page-everyone",LA,"  keep(records, insider)\n}","  let _ = insider;\n  keep(records, true)\n}",LO,OUT_PAGES,"only its people see it on the organisation's page"),
 ("s4-out-page-no-one",LA,"  keep(records, insider)\n}","  let _ = insider;\n  keep(records, false)\n}",LO,OUT_PAGES,"its people still see it on the organisation's page"),
 ("s4-admin-poster-grant",LA,"  crate::grants::can_i(Ability::ModerateListings, None)\n}\n\n/// While a listing\'s organisation is out","  Ok(None)\n}\n\n/// While a listing\'s organisation is out",LO,OUT_USUAL,"an administrator who posted carries their grant while the organisation is out"),
 ("s4-out-no-archive",CO,"  // The creator needs no grant; an admin carries theirs, not the last writer's.\n  refuse_while_organisation_out(&current_offer.organization, false)?;\n","  // The creator needs no grant; an admin carries theirs, not the last writer's.\n",LO,OUT_USUAL,"no offer archived by its poster while the organisation is out"),
 ("s4-out-no-edit-request",CR_,"  updated_request.status_reason = current_request.status_reason.clone();\n  refuse_while_organisation_out(&current_request.organization, false)?;\n","  updated_request.status_reason = current_request.status_reason.clone();\n",LO,OUT_USUAL,"no request edited by its poster while the organisation is out"),
 ("s4-out-no-archive-request",CR_,"  // The creator needs no grant; an admin carries theirs, not the last writer's.\n  refuse_while_organisation_out(&current_request.organization, false)?;\n","  // The creator needs no grant; an admin carries theirs, not the last writer's.\n",LO,OUT_USUAL,"no request archived by its poster while the organisation is out"),
 ("s4-return-shown",XC,"      if !utils::listing_authority::revision_shown_publicly(&offer)? {\n        return Err(utils::errors::OrganizationsError::ListingsPaused.into());\n      }\n","",LO,OUT_USUAL,"a paused organisation's offer is no return"),
 ("s4-creator-grant-moderation",LA,"  if is_creator && new.grant.is_some() {\n    if let Err(reason) = check_act(&new.grant, author, &Ability::ModerateListings, &None)? {\n      return refuse(ListingValidationError::CreatorGrantNotModeration(reason.to_string()));\n    }\n  }\n","",LO,CREATOR_GRANT,"a poster's change carries no grant or their moderation grant"),
 ("s4-return-on-accept",XC,"    refuse_if_removed(&agreement.listing, &agreement.listing_type)?;\n    refuse_if_return_gone(&agreement.reciprocal_offer)?;","    refuse_if_removed(&agreement.listing, &agreement.listing_type)?;",LO,OUT_USUAL,"nothing accepted with a paused organisation's offer as the return"),
 ("s4-return-on-counter",XC,"  refuse_if_removed(&countered.listing, &countered.listing_type)?;\n  refuse_if_return_gone(&countered.reciprocal_offer)?;","  refuse_if_removed(&countered.listing, &countered.listing_type)?;",LO,OUT_USUAL,"no counter with a paused organisation's offer as the return"),
 ("s4-admin-poster-request",CR_,"  if is_creator {\n    return creator_grant_while_out(organization);\n  }","  if is_creator {\n    return Ok(None);\n  }",LO,OUT_USUAL,"an administrator who posted a request carries their grant while the organisation is out"),
 ("s4-admin-poster-restore",CO,"    return if removing { Ok(None) } else { creator_grant_while_out(organization) };","    return Ok(None);",LO,OUT_USUAL,"an administrator who posted restores their own removal with their grant while the organisation is out"),
 ("s4-restore-counts",LA,"    if revision_counts(creator, update.action_address())? {","    if true {",LO,RESTORE_COUNTS,"only a restore that counted answers a removal"),
]
