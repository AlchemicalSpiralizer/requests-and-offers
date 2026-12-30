# Each leg: id, file, old, new, target, case, rule.
LA="dnas/requests_and_offers/utils/src/listing_authority.rs"
UG="dnas/requests_and_offers/utils/src/grants.rs"
AG="dnas/requests_and_offers/zomes/integrity/administration/src/grants.rs"
OL="dnas/requests_and_offers/zomes/integrity/users_organizations/src/links.rs"
OR="dnas/requests_and_offers/zomes/integrity/users_organizations/src/removal.rs"
OI="dnas/requests_and_offers/zomes/integrity/users_organizations/src/lib.rs"
CO="dnas/requests_and_offers/zomes/coordinator/offers/src/offer.rs"
AL="dnas/requests_and_offers/zomes/integrity/administration/src/lib.rs"
OO="dnas/requests_and_offers/zomes/integrity/users_organizations/src/organization.rs"
EX="dnas/requests_and_offers/zomes/integrity/exchanges/src/lib.rs"
XA="exchanges_attacks"
G="grants"; LO="listings_for_organisations"; LR="link_rules"; CR="chain_root_reads"
CONSENT="consent_is_checked_past_the_coordinator"
POST="posting_for_an_organisation_is_checked_past_the_coordinator"
REMOVE="a_coordinator_removes_and_restores_an_organisations_listing"
REASON="a_removal_by_someone_else_needs_a_reason_past_the_coordinator"
MANAGE="a_listing_posted_for_an_organisation_is_managed_by_its_coordinators"
IR="invitations_and_removals_are_checked_past_the_coordinator"
LS="a_listings_organisation_and_status_are_checked_past_the_coordinator"
ADMORG="an_administrator_cannot_post_for_something_that_is_not_an_organisation"
AC="dnas/requests_and_offers/zomes/coordinator/administration/src/invitations.rs"
UOC="dnas/requests_and_offers/zomes/coordinator/users_organizations/src/organization.rs"
IOL="dnas/requests_and_offers/zomes/integrity/offers/src/links.rs"
STANDS="a_removal_stands_until_a_restore_follows_it"
AI="dnas/requests_and_offers/zomes/coordinator/administration/src/invitations.rs"
UOC="dnas/requests_and_offers/zomes/coordinator/users_organizations/src/organization.rs"
CASE="a_removed_member_returns_only_by_a_new_invitation"
IRL="dnas/requests_and_offers/zomes/integrity/requests/src/links.rs"
OLDER="an_invitation_written_before_a_removal_brings_no_one_back"
UNNAMED="a_member_link_a_removal_did_not_name_counts_for_nothing"
EVERY="removing_a_member_ends_every_member_link_they_hold"
REVOKED="a_revoked_coordinator_removes_no_one_and_names_no_contact"
LASTMEMBER="the_last_member_leaves_and_the_organisation_stays"
LEAVER="a_coordinator_who_leaves_is_off_the_coordinator_list"
REJOIN="a_former_coordinator_does_not_rejoin_on_a_revoked_grant"
MIXED="a_removal_from_membership_spends_a_coordinator_invitation"
LIMIT="inviting_stops_where_consent_stops_counting"
XC="dnas/requests_and_offers/zomes/coordinator/exchanges/src/exchange.rs"
ACTIVE="an_active_list_links_the_original_never_a_revision"
LISTS="a_profile_or_organisation_list_links_the_original_never_a_revision"
SELF="a_stand_in_does_not_answer_a_proposal_about_their_own_interest"
GONE="a_removed_listing_takes_no_interest_and_no_proposal"
LEGS=[
 # Step 1
 ("s1-contact-role-act",OL,"    Err(reason) => invalid(OrganizationValidationError::ContactIsRoleAct(reason.to_string())),","    Err(_) => Ok(ValidateCallbackResult::Valid),",G,"approval_makes_the_creator_coordinator_and_only_of_that_organisation","the contact link carries a ManageOrganisation grant"),
 # Step 2: consent
 ("s2-network-role-consent",AG,"        return invalid(InvitationValidationError::NetworkRoleNeedsConsent);","        return Ok(ValidateCallbackResult::Valid);",G,"a_grant_is_refused_when_its_author_has_no_authority_for_it","an administrator or steward is never granted by a granter"),
 ("s2-invite-may-grant",AG,"      if !may_grant(inviter_role, &grant.scope, role_offered, scope) {","      if false && !may_grant(inviter_role, &grant.scope, role_offered, scope) {",G,CONSENT,"an invitation offers no more than the inviter could grant"),
 ("s2-accept-offers",AG,"  if invitation.offer != offered {","  if false && invitation.offer != offered {",G,CONSENT,"an acceptance takes exactly what was offered"),
 ("s2-accept-device",UG,"    return Ok(Err(InvitationValidationError::DeviceNotInvitees));","    return Ok(Ok(()));",G,CONSENT,"the accepting device is the invited person's"),
 ("s2-accept-once",AG,"  if accepted_before(author, invitation_hash, prev_action)? {","  if false && accepted_before(author, invitation_hash, prev_action)? {",G,CONSENT,"a device accepts an invitation once"),
 ("s2-removal-role-act",OR,"    Err(reason) => invalid(OrganizationValidationError::RemovalIsRoleAct(reason.to_string())),","    Err(_) => Ok(ValidateCallbackResult::Valid),",G,CONSENT,"removing someone needs the ability to"),
 ("s2-leaving-own",OR,"      Err(_) => invalid(OrganizationValidationError::LeavingNotYourOwn),","      Err(_) => Ok(ValidateCallbackResult::Valid),",G,CONSENT,"leaving is for your own link only"),
 ("s2-membership-tombstone",OI,"        return invalid(OrganizationValidationError::MembershipTombstoneRefused);","        return Ok(ValidateCallbackResult::Valid);",G,CONSENT,"membership links are never tombstoned"),
 # Step 3: listings
 ("s3-post-for-org",LA,"        match check_act(grant, author, &Ability::PostForOrganisation, &Some(org.clone()))? {","        match Ok::<(), String>(()) {",LO,POST,"posting for an organisation needs PostForOrganisation"),
 ("s3-org-fixed",LA,"  if new.organization != before.organization || new.organization_grant != before.organization_grant {","  if false {",LO,POST,"a listing's organisation never changes"),
 ("s3-org-link",LA,"    _ => refuse(ListingValidationError::LinkedToAnotherOrganisation),","    _ => Ok(ValidateCallbackResult::Valid),",LO,POST,"an organisation link joins the organisation the listing names"),
 ("s3-removal-reason",LA,"    if is_creator {\n      return Ok(ValidateCallbackResult::Valid);\n    }\n    return match may_moderate(new, author)? {\n      Ok(()) if has_reason(new) => Ok(ValidateCallbackResult::Valid),\n      Ok(()) => refuse(ListingValidationError::StatusReasonRequired),","    if is_creator {\n      return Ok(ValidateCallbackResult::Valid);\n    }\n    return match may_moderate(new, author)? {\n      Ok(()) if has_reason(new) => Ok(ValidateCallbackResult::Valid),\n      Ok(()) => Ok(ValidateCallbackResult::Valid),",LO,REASON,"removing someone else's listing needs a reason"),
 ("s3-restore-others",LA,"        refuse(ListingValidationError::RestoreOfAnothersRemoval)","        Ok(ValidateCallbackResult::Valid)",LO,REMOVE,"an author cannot undo someone else's removal (ruling 71)"),
 ("s3-removal-role-act",LA,"      Err(reason) => refuse(ListingValidationError::RemovalIsRoleAct { what: noun.with_article.to_string(), reason }),\n    };\n  }\n\n  // Any other change","      Err(_reason) => Ok(ValidateCallbackResult::Valid),\n    };\n  }\n\n  // Any other change",LO,REMOVE,"removing someone else's listing needs ModerateListings or ManageListings"),
 ("s3-change-role-act",LA,"    Err(reason) => refuse(ListingValidationError::ChangeIsRoleAct { what: noun.with_article.to_string(), reason }),","    Err(_reason) => Ok(ValidateCallbackResult::Valid),",LO,MANAGE,"changing someone else's listing needs ManageListings"),
 ("s3-tombstone",LA,"  refuse(ListingValidationError::ListingTombstone(noun.kind.to_string()))","  Ok(ValidateCallbackResult::Valid)",LR,"a_listing_is_removed_never_tombstoned","a listing is removed, never tombstoned"),
 # Step 3: read-side fixes in the coordinator
 ("s3-creator-from-root",CO,"  let offer_hash = resolve_chain_root(offer_hash);\n  let link_type_filter = LinkTypes::OfferCreator","  let offer_hash = offer_hash;\n  let link_type_filter = LinkTypes::OfferCreator",LO,MANAGE,"the creator is read from the chain root (#692)"),
 ("s3-archived-from-root",CO,"        link.target = resolve_chain_root(revision).into();","        link.target = revision.into();",CR,"an_archived_offer_removed_leaves_the_archived_list","the archived list reads from the chain root"),
 # Added with the forgery tests of 23 December (rules no Sweettest reached before)
 ("s2-invite-grant-holder",AG,"    return invalid(InvitationValidationError::NotByGrantHolder);","    return Ok(ValidateCallbackResult::Valid);",G,IR,"an invitation is written by its grant's holder"),
 ("s2-invite-no-member",AG,"        return invalid(InvitationValidationError::MemberRoleNotInvited);","        return Ok(ValidateCallbackResult::Valid);",G,IR,"no invitation to the member role"),
 ("s2-invite-add-members",AG,"      if grant_covers(inviter_role, &grant.scope, &Ability::AddMembers, &scope) {","      if true {",G,IR,"inviting into an organisation needs AddMembers"),
 ("s2-withdraw-inviter",AL,"      if &inviter == action.author() {","      if true {",G,IR,"only the inviter withdraws an invitation"),
 ("s2-index-tombstone",AL,"      LinkTypes::InvitationsFor => invalid(InvitationValidationError::IndexTombstoneRefused),","      LinkTypes::InvitationsFor => Ok(ValidateCallbackResult::Valid),",G,IR,"the invitations index is never tombstoned"),
 ("s2-index-link",AG,"  if &inviter != link_author || base != &AnyLinkableHash::from(invitation.invitee) {","  if false {",G,IR,"an invitations link runs from the invitee, by the inviter"),
 ("s2-accept-names-invitation",UG,"  if !is_administration_entry(record.action(), INVITATION_ENTRY_INDEX)? {","  if false {",G,IR,"an acceptance names a real invitation"),
 ("s2-accept-by-holder",AG,"    return invalid(InvitationValidationError::AcceptedNotByHolder);","    return Ok(ValidateCallbackResult::Valid);",G,IR,"an acceptance is written by its holder"),
 ("s2-device-proof-shape",UG,"  let ActionData::CreateLink(link) = &record.action().data else {\n    return Ok(Err(InvitationValidationError::DeviceProofNotUserAgents));","  let ActionData::CreateLink(link) = &record.action().data else {\n    return Ok(Ok(()));",G,IR,"a device proof is a link"),
 ("s2-invitation-no-update",AL,"    EntryTypes::Invitation(_) if is_update => invalid(InvitationValidationError::UpdateRefused),","    EntryTypes::Invitation(_) if is_update => Ok(ValidateCallbackResult::Valid),",G,IR,"an invitation is never updated"),
 ("s2-removal-reason-length",OR,"    return invalid(OrganizationValidationError::RemovalReasonTooLong(MAX_REMOVAL_REASON_BYTES));","    return Ok(ValidateCallbackResult::Valid);",G,IR,"a removal's reason has a limit"),
 ("s2-removal-of-membership",OR,"    return invalid(OrganizationValidationError::RemovalNotOfMembership);","    return Ok(ValidateCallbackResult::Valid);",G,IR,"a removal names a membership link"),
 ("s2-removal-no-update",OI,"    EntryTypes::Removal(_) if update_of.is_some() => invalid(OrganizationValidationError::RemovalIsARecord),","    EntryTypes::Removal(_) if update_of.is_some() => Ok(ValidateCallbackResult::Valid),",G,IR,"a removal is never updated"),
 ("s2-removal-link-base",OR,"    _ => invalid(OrganizationValidationError::RemovalLinkMismatch),\n  }\n}","    _ => Ok(ValidateCallbackResult::Valid),\n  }\n}",G,IR,"a removals link runs from the organisation"),
 ("s3-grant-needs-org",LA,"      (None, Some(_)) => refuse(ListingValidationError::OrganisationGrantWithoutOrganisation(kind)),","      (None, Some(_)) => Ok(ValidateCallbackResult::Valid),",LO,LS,"an organisation grant needs an organisation"),
 ("s3-org-is-original",LA,"        if !is_organisation(org)? {","        if false {",LO,ADMORG,"a listing's organisation is a real organisation"),
 ("s3-not-born-removed",LA,"      return refuse(ListingValidationError::PostedRemoved(kind));","      return Ok(ValidateCallbackResult::Valid);",LO,LS,"a listing cannot start removed"),
 ("s3-reason-length",LA,"  if new.status_reason.as_ref().is_some_and(|r| r.len() > MAX_STATUS_REASON) {","  if false {",LO,LS,"a status reason has a limit"),
 ("s3-removal-only-status",LA,"      return refuse(ListingValidationError::RemovalChangesContent);","      return Ok(ValidateCallbackResult::Valid);",LO,LS,"removing changes only the status"),
 ("s2-membership-offers",OO,"  if invitation.offer != offered || target_address != &AnyLinkableHash::from(invitation.invitee.clone()) {","  if false {",G,IR,"a member link accepts a membership invitation for this organisation"),
 ("s3-listing-side",EX,"  if agreement.counters.is_none() && !stands_for_listing(&listing_side, &listing, &agreement.listing_grant)? {","  if false {",XA,"a_proposals_listing_side_is_its_poster_or_stands_for_it","a proposal's listing side is its poster or stands for it"),
 # Review fixes (r07)
 ("s2-consent-chain",AC,"  if depth > MAX_CONSENT_DEPTH {\n    return Ok(false);\n  }","  if true {\n    return Ok(true);\n  }",G,"a_withdrawn_invitation_confers_nothing","a grant counts only if its inviter's did"),
 ("s2-roster-consent","dnas/requests_and_offers/zomes/coordinator/administration/src/grants.rs","    if !is_revoked(&hash)? && crate::invitations::accepted_in_time(&hash, &grant)? {","    if !is_revoked(&hash)? {",G,"a_withdrawn_invitation_confers_nothing","the administrators roster asks consent"),
 ("s2-member-grant-counts",UOC,"        Some(grant_hash) if for_this_organisation => utils::external_local_call::<_, bool>(\n          \"grant_stood_when_linked\",\n          \"administration\",\n          GrantAtInput { grant: grant_hash, at: link.timestamp },\n        )?,","        Some(grant_hash) if for_this_organisation => { let _ = grant_hash; true }",G,"a_withdrawn_invitation_confers_nothing","a member link's coordinator grant must have been consented to"),
 ("s2-profile-author",OI,"          if content == ValidateCallbackResult::Valid\n","          if false && content == ValidateCallbackResult::Valid\n",G,"a_profile_is_updated_only_by_its_author","a profile is updated only by its author"),
 ("s2-org-delete-creator",OI,"    Some(EntryTypes::Organization(_)) if action.author() == original_action.author() => {","    Some(EntryTypes::Organization(_)) if true => {",G,"an_organisation_is_withdrawn_by_its_creator_before_approval_and_never_deleted_after","an organisation is deleted only by its creator"),
 ("s2-withdraw-proposal-only",UOC,"  if creator == agent_info()?.agent_initial_pubkey && !ever_had_a_coordinator(organization)? {","  if creator == agent_info()?.agent_initial_pubkey {",G,"an_organisation_is_withdrawn_by_its_creator_before_approval_and_never_deleted_after","only a proposal is withdrawn"),
 ("s2-withdrawal",AC,"  if details.deletes.iter().any(|delete| delete.action().timestamp() <= at) {","  if false {",G,"a_withdrawn_invitation_confers_nothing","a withdrawn invitation confers nothing"),
 ("s2-removals-read",UOC,"        removed.insert(removal.link);","        let _ = removal;",G,"removals_end_each_link_and_someone_invited_back_counts_again","readers leave out a link a removal names"),
 ("s3-removal-stands",LA,"    if let Some(at) = unanswered_removal(&hash)? {","    if let Some(at) = None::<Timestamp> {",LO,STANDS,"a removal stands until a restore follows it"),
 ("s3-update-link-chain",IOL,"        LinkTypes::OfferUpdates => check_update_link(base, target, \"OfferUpdates\", \"an offer\"),\n","",LO,STANDS,"an update link points at a revision of that listing"),
 ("s3-change-while-removed",LA,"      return refuse(ListingValidationError::ChangeWhileRemoved(kind));","      return Ok(ValidateCallbackResult::Valid);",LO,STANDS,"a removed listing takes no change but a restore"),
 ("s3-own-removal",LA,"    if matches!(creator_of(replaced.action)?, Ok(creator) if creator == removed_by) {","    if false {",LO,"a_listing_its_creator_removed_is_restored_only_by_its_creator","a listing its creator removed is restored only by its creator"),
 ("s3-moderator-removal",LA,"    if check_act(&before.grant, &removed_by, &Ability::ModerateListings, &None)?.is_ok() {","    if false {",LO,"a_listing_a_moderator_removed_is_restored_only_by_a_moderator","a moderator's removal is restored only by a moderator"),
 ("s3-stand-in-counter",EX,"  } else if agreement.counters.is_some() && stands_for_listing(author, &listing, &agreement.listing_grant)? {","  } else if agreement.counters.is_some() {",LO,"a_stand_in_counters_a_proposal_sent_to_the_listing_and_nobody_else_does","only a stand-in counters for the listing"),
 ("s3-links-never-tombstoned",IOL,"      name: \"OfferCreator\",\n      base: End::Record(&[OFFER]),\n      target: End::Record(&[USER]),\n      writer: Writer::AuthorOfBoth,\n      tombstone: Tombstone::Never,","      name: \"OfferCreator\",\n      base: End::Record(&[OFFER]),\n      target: End::Record(&[USER]),\n      writer: Writer::AuthorOfBoth,\n      tombstone: Tombstone::Author,",LO,"a_listings_own_links_are_never_tombstoned","a listing's own links are never tombstoned"),
 ("s3-request-links-never-tombstoned",IRL,"      name: \"RequestCreator\",\n      base: End::Record(&[REQUEST]),\n      target: End::Record(&[USER]),\n      writer: Writer::AuthorOfBoth,\n      tombstone: Tombstone::Never,","      name: \"RequestCreator\",\n      base: End::Record(&[REQUEST]),\n      target: End::Record(&[USER]),\n      writer: Writer::AuthorOfBoth,\n      tombstone: Tombstone::Author,",LO,"a_listings_own_links_are_never_tombstoned","a request's creator link is never tombstoned"),
 ("s3-stand-in-party",EX,"  if stands_for_listing(author, &listing, listing_grant)? {","  if true {",LO,"only_a_party_or_a_stand_in_completes_reviews_or_cancels","only a party or a stand-in completes, reviews or cancels"),
 # Soushi's review at 637a1413: an invitation is spent once taken up
 ("s12-listed-spent",AI,"    if taken_up(&hash)? {\n      continue;","    if false {\n      continue;","grants",OLDER,"a spent invitation is not listed"),
 ("s12-accept-spent",AI,"  if taken_up(&invitation_hash)? {","  if false {","grants",CASE,"the app refuses a spent invitation"),
 ("s12-first-take-up",UOC,"      first_to_take_up(&every_link, &invitation, &link)\n        && ","      ","grants",UNNAMED,"a member link counts only as the first to take its invitation up"),
 # Soushi's review at bd2189df: no way back after a removal but a new invitation
 ("s12-older-listed",AI,"    if ended_since_invited(&invitation, invited_at, now)? {\n      continue;\n    }\n","",G,OLDER,"an invitation written before a removal is not listed"),
 ("s12-older-accept",AI,"  if ended_since_invited(&invitation, invited_at, now)? {\n    return Err(AdministrationError::InvitationPredatesRemoval.into());\n  }\n","",G,OLDER,"the app refuses an invitation written before a removal"),
 ("s12-older-grant",AI,"      if ended_since_invited(&invitation, invited_at, written)? {\n        return Ok(false);\n      }\n","",G,OLDER,"a grant from an invitation written before a removal confers nothing"),
 ("s12-older-member-link",UOC,"        && !removed_since_invited(&organization_original_action_hash, &member, &invitation, link.timestamp)?\n","",G,OLDER,"a member link from an invitation written before a removal counts no one"),
 ("s12-every-member-link",UOC,"  for link in &theirs {\n    remove_link(&input.organization_original_action_hash.0, link, grant.clone(), None)?;\n  }","  if let Some(link) = theirs.first() {\n    remove_link(&input.organization_original_action_hash.0, link, grant.clone(), None)?;\n  }",G,EVERY,"removing a member ends every member link they hold"),
 ("s12-removal-stood-read",UOC,"        if removal_counts(&removal, record.action().timestamp())? {","        if true {","grants",REVOKED,"a removal counts only on a grant that stood"),
 ("s12-removal-stood-ended",UOC,"    if !removal_counts(&removal, at)? {\n      continue;\n    }","    if false {\n      continue;\n    }","grants",REVOKED,"a removal on a revoked grant spends no invitation"),
 ("s12-contact-stood",UOC,"    if utils::external_local_call::<_, bool>(\n      \"grant_stood_when_linked\",\n      \"administration\",\n      GrantAtInput { grant, at: link.timestamp },\n    )? {\n      counted.push(link);","    if { let _ = grant; true } {\n      counted.push(link);","grants",REVOKED,"a contact link counts only on a grant that stood"),
 ("s12-last-member-leaves",UOC,"  if others == 0 && require_withdrawable(&original_action_hash).is_ok() {","  if others == 0 {","grants",LASTMEMBER,"the last member leaves an organisation that has had a coordinator"),
 ("s12-remove-before-revoke",UOC,"  // The removal first: it counts only on a grant that stood when it was written, and\n  // a coordinator leaving removes themselves on their own grant, which goes next.\n  remove_link(&input.organization_original_action_hash.0, &link, grant, None)?;\n\n  // Their coordinator grants go with the link; what they did as coordinator stands.\n  for agent in get_user_agents(input.user_original_action_hash.0.clone())? {\n    revoke_roles_of(RevokeRolesOfInput {\n      holder: agent,\n      role: Role::OrgCoordinator,\n      scope: Some(input.organization_original_action_hash.0.clone()),\n      reason: \"removed as coordinator\".to_string(),\n    })?;\n  }\n","  for agent in get_user_agents(input.user_original_action_hash.0.clone())? {\n    revoke_roles_of(RevokeRolesOfInput {\n      holder: agent,\n      role: Role::OrgCoordinator,\n      scope: Some(input.organization_original_action_hash.0.clone()),\n      reason: \"removed as coordinator\".to_string(),\n    })?;\n  }\n  remove_link(&input.organization_original_action_hash.0, &link, grant, None)?;\n","grants",LEAVER,"a coordinator's removal is written before their grants are revoked"),
 ("s12-grant-stood",AI,"  if revocations.iter().any(|link| link.timestamp <= input.at) {\n    return Ok(false);\n  }\n  accepted_in_time(&input.grant, &grant)","  let _ = revocations;\n  accepted_in_time(&input.grant, &grant)",G,REJOIN,"a member link counts on a coordinator grant only if it stood when written"),
 ("s12-coordinator-by-membership",AI,"        if removed {\n          return Ok(true);\n        }\n","        let _ = removed;\n",G,MIXED,"a removal from membership spends a coordinator invitation"),
 ("s12-consent-limit",AI,"  if steps_to_root(&grant)? + 1 > MAX_CONSENT_DEPTH {\n    return Err(AdministrationError::InvitationTooDeep.into());\n  }\n","",G,LIMIT,"inviting stops where consent stops counting"),
 # Step 3, Sacha's review at d4a40ff0
 ("s3-active-original-offers",IOL,"      name: \"ActiveOffers\",\n      base: End::Path(ACTIVE),\n      target: End::Original(&[OFFER]),","      name: \"ActiveOffers\",\n      base: End::Path(ACTIVE),\n      target: End::Record(&[OFFER]),",LO,ACTIVE,"an active-offers link names the original"),
 ("s3-active-original-requests",IRL,"      name: \"ActiveRequests\",\n      base: End::Path(ACTIVE),\n      target: End::Original(&[REQUEST]),","      name: \"ActiveRequests\",\n      base: End::Path(ACTIVE),\n      target: End::Record(&[REQUEST]),",LO,ACTIVE,"an active-requests link names the original"),
 ("s3-user-offers-original",IOL,"      name: \"UserOffers\",\n      base: End::Record(&[USER]),\n      target: End::Original(&[OFFER]),","      name: \"UserOffers\",\n      base: End::Record(&[USER]),\n      target: End::Record(&[OFFER]),",LO,LISTS,"a profile's offers link names the original"),
 ("s3-org-offers-original",IOL,"      name: \"OrganizationOffers\",\n      base: End::Record(&[ORGANIZATION]),\n      target: End::Original(&[OFFER]),","      name: \"OrganizationOffers\",\n      base: End::Record(&[ORGANIZATION]),\n      target: End::Record(&[OFFER]),",LO,LISTS,"an organisation's offers link names the original"),
 ("s3-user-requests-original",IRL,"      name: \"UserRequests\",\n      base: End::Record(&[USER]),\n      target: End::Original(&[REQUEST]),","      name: \"UserRequests\",\n      base: End::Record(&[USER]),\n      target: End::Record(&[REQUEST]),",LO,LISTS,"a profile's requests link names the original"),
 ("s3-org-requests-original",IRL,"      name: \"OrganizationRequests\",\n      base: End::Record(&[ORGANIZATION]),\n      target: End::Original(&[REQUEST]),","      name: \"OrganizationRequests\",\n      base: End::Record(&[ORGANIZATION]),\n      target: End::Record(&[REQUEST]),",LO,LISTS,"an organisation's requests link names the original"),
 ("s3-self-answer-app",XC,"  if interest.user == *me {","  if false {",LO,SELF,"the app refuses a stand-in answering or countering their own proposal"),
 ("s3-self-answer-validation",EX,"      if author_of(&interest) == *author {","      if false {",LO,SELF,"validation refuses a stand-in answering their own proposal"),
 ("s3-removed-no-interest",XC,"  let listing = root(input.listing)?;\n  refuse_if_removed(&listing, &input.listing_type)?;","  let listing = root(input.listing)?;",LO,GONE,"a removed listing takes no interest"),
 ("s3-removed-no-agreement",XC,"  refuse_if_removed(&listing, &interest_entry.listing_type)?;\n","",LO,GONE,"a removed listing takes no proposal"),
 ("s3-removed-no-counter",XC,"  refuse_if_removed(&countered.listing, &countered.listing_type)?;\n","",LO,GONE,"a removed listing takes no counter"),
 ("s3-removed-no-acceptance",XC,"  if input.accepted {\n    refuse_if_removed(&agreement.listing, &agreement.listing_type)?;\n  }\n","",LO,GONE,"a proposal on a removed listing is not accepted"),
]
