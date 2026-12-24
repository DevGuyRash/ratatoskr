use rtk_api::{LocalClient, Operation, Request, StreamOperation, ops};
use serde_json::Value;
use std::time::Duration;

pub fn exchange(
    client: &LocalClient,
    request: Request,
) -> std::pin::Pin<Box<dyn std::future::Future<Output = Value> + '_>> {
    match request {
        Request::InterruptReports(args) => Box::pin(unary::<ops::InterruptReports>(client, args)),
        Request::SpaceSearch(args) => Box::pin(unary::<ops::SpaceSearch>(client, args)),
        Request::MessageModerate(args) => Box::pin(unary::<ops::MessageModerate>(client, args)),
        Request::MessageLineage(args) => Box::pin(unary::<ops::MessageLineage>(client, args)),
        Request::BudgetApply(args) => Box::pin(unary::<ops::BudgetApply>(client, args)),
        Request::BudgetGet(args) => Box::pin(unary::<ops::BudgetGet>(client, args)),
        Request::BudgetBinding(args) => Box::pin(unary::<ops::BudgetBinding>(client, args)),
        Request::SafetyApply(args) => Box::pin(unary::<ops::SafetyApply>(client, args)),
        Request::SafetyGet(args) => Box::pin(unary::<ops::SafetyGet>(client, args)),
        Request::RequestForceClose(args) => Box::pin(unary::<ops::RequestForceClose>(client, args)),
        Request::RequestForceCloseGet(args) => {
            Box::pin(unary::<ops::RequestForceCloseGet>(client, args))
        }
        Request::RequestConstraintsAdd(args) => {
            Box::pin(unary::<ops::RequestConstraintsAdd>(client, args))
        }
        Request::RequestConstraintsGet(args) => {
            Box::pin(unary::<ops::RequestConstraintsGet>(client, args))
        }
        Request::MessageDerived(args) => Box::pin(unary::<ops::MessageDerived>(client, args)),
        Request::Summarize(args) => Box::pin(unary::<ops::Summarize>(client, args)),
        Request::DerivativeConsentPublish(args) => {
            Box::pin(unary::<ops::DerivativeConsentPublish>(client, args))
        }
        Request::Floor(args) => Box::pin(unary::<ops::Floor>(client, args)),
        Request::CoordinationApply(args) => Box::pin(unary::<ops::CoordinationApply>(client, args)),
        Request::CoordinationGet(args) => Box::pin(unary::<ops::CoordinationGet>(client, args)),
        Request::WaitFor(args) => Box::pin(unary::<ops::WaitFor>(client, args)),
        Request::HandlingBegin(args) => Box::pin(unary::<ops::HandlingBegin>(client, args)),
        Request::HandlingReport(args) => Box::pin(unary::<ops::HandlingReport>(client, args)),
        Request::HandlingGet(args) => Box::pin(unary::<ops::HandlingGet>(client, args)),

        Request::ExtAuthorize(args) => Box::pin(unary::<ops::ExtAuthorize>(client, args)),
        Request::ExtInstall(args) => Box::pin(unary::<ops::ExtInstall>(client, args)),
        Request::ExtGrant(args) => Box::pin(unary::<ops::ExtGrant>(client, args)),
        Request::ExtInvoke(args) => Box::pin(unary::<ops::ExtInvoke>(client, args)),
        Request::ExtRemove(args) => Box::pin(unary::<ops::ExtRemove>(client, args)),
        Request::ExtSwap(args) => Box::pin(unary::<ops::ExtSwap>(client, args)),
        Request::SpaceInventory(args) => Box::pin(unary::<ops::SpaceInventory>(client, args)),
        Request::SpaceLabelsSet(args) => Box::pin(unary::<ops::SpaceLabelsSet>(client, args)),
        Request::EgressPrepareJoin(args) => Box::pin(unary::<ops::EgressPrepareJoin>(client, args)),
        Request::EgressPublish(args) => Box::pin(unary::<ops::EgressPublish>(client, args)),
        Request::EgressRefresh(args) => Box::pin(unary::<ops::EgressRefresh>(client, args)),
        Request::EgressAcknowledge(args) => Box::pin(unary::<ops::EgressAcknowledge>(client, args)),
        Request::AdmissionReattest(args) => Box::pin(unary::<ops::AdmissionReattest>(client, args)),
        Request::DisclosureDetail(args) => Box::pin(unary::<ops::DisclosureDetail>(client, args)),
        Request::ConfigGet(args) => Box::pin(unary::<ops::ConfigGet>(client, args)),
        Request::ConfigSet(args) => Box::pin(unary::<ops::ConfigSet>(client, args)),
        Request::Evidence(args) => Box::pin(unary::<ops::Evidence>(client, args)),
        Request::SpacePolicySetEnvelope(args) => {
            Box::pin(unary::<ops::SpacePolicySetEnvelope>(client, args))
        }
        Request::SpaceLegalHoldApply(args) => {
            Box::pin(unary::<ops::SpaceLegalHoldApply>(client, args))
        }
        Request::CallSetSpeakingMode(args) => {
            Box::pin(unary::<ops::CallSetSpeakingMode>(client, args))
        }
        Request::ApprovalList(args) => Box::pin(unary::<ops::ApprovalList>(client, args)),
        Request::ApprovalPropose(args) => Box::pin(unary::<ops::ApprovalPropose>(client, args)),
        Request::ApprovalRevoke(args) => Box::pin(unary::<ops::ApprovalRevoke>(client, args)),
        Request::MentionResults(args) => Box::pin(unary::<ops::MentionResults>(client, args)),
        Request::MentionPull(args) => Box::pin(unary::<ops::MentionPull>(client, args)),
        Request::SubscriptionList(args) => Box::pin(unary::<ops::SubscriptionList>(client, args)),
        Request::QuietHoursSet(args) => Box::pin(unary::<ops::QuietHoursSet>(client, args)),
        Request::QuietHoursGet(args) => Box::pin(unary::<ops::QuietHoursGet>(client, args)),
        Request::QuorumArrange(args) => Box::pin(unary::<ops::QuorumArrange>(client, args)),
        Request::QuorumList(args) => Box::pin(unary::<ops::QuorumList>(client, args)),
        Request::LocatorRotate(args) => Box::pin(unary::<ops::LocatorRotate>(client, args)),
        Request::NoticeCancel(args) => Box::pin(unary::<ops::NoticeCancel>(client, args)),
        Request::StateWriters(args) => Box::pin(unary::<ops::StateWriters>(client, args)),
        Request::SubscriptionRequest(args) => {
            Box::pin(unary::<ops::SubscriptionRequest>(client, args))
        }
        Request::ReputationInspect(args) => Box::pin(unary::<ops::ReputationInspect>(client, args)),
        Request::ReputationRespond(args) => Box::pin(unary::<ops::ReputationRespond>(client, args)),
        Request::HandleIssue(args) => Box::pin(unary::<ops::HandleIssue>(client, args)),
        Request::HandleRename(args) => Box::pin(unary::<ops::HandleRename>(client, args)),
        Request::Up(args) => Box::pin(unary::<ops::Up>(client, args)),
        Request::Install(args) => Box::pin(unary::<ops::Install>(client, args)),
        Request::DaemonStart(args) => Box::pin(unary::<ops::DaemonStart>(client, args)),
        Request::DaemonStop(args) => Box::pin(unary::<ops::DaemonStop>(client, args)),
        Request::DaemonStatus(args) => Box::pin(unary::<ops::DaemonStatus>(client, args)),
        Request::Run(args) => Box::pin(unary::<ops::Run>(client, args)),
        Request::SpaceCreate(args) => Box::pin(unary::<ops::SpaceCreate>(client, args)),
        Request::SpaceList(args) => Box::pin(unary::<ops::SpaceList>(client, args)),
        Request::SpaceGet(args) => Box::pin(unary::<ops::SpaceGet>(client, args)),
        Request::SpaceUpdate(args) => Box::pin(unary::<ops::SpaceUpdate>(client, args)),
        Request::SpaceLeave(args) => Box::pin(unary::<ops::SpaceLeave>(client, args)),
        Request::SpaceClose(args) => Box::pin(unary::<ops::SpaceClose>(client, args)),
        Request::SpaceInvite(args) => Box::pin(unary::<ops::SpaceInvite>(client, args)),
        Request::SpaceInviteWithdraw(args) => {
            Box::pin(unary::<ops::SpaceInviteWithdraw>(client, args))
        }
        Request::SpaceRemove(args) => Box::pin(unary::<ops::SpaceRemove>(client, args)),
        Request::SpaceFork(args) => Box::pin(unary::<ops::SpaceFork>(client, args)),
        Request::SpaceRecovery(args) => Box::pin(unary::<ops::SpaceRecovery>(client, args)),
        Request::SpaceRecover(args) => Box::pin(unary::<ops::SpaceRecover>(client, args)),
        Request::ReportOffer(args) => Box::pin(unary::<ops::ReportOffer>(client, args)),
        Request::ReportDeclare(args) => Box::pin(unary::<ops::ReportDeclare>(client, args)),
        Request::ReportRecipients(args) => Box::pin(unary::<ops::ReportRecipients>(client, args)),
        Request::ReportPreserve(args) => Box::pin(unary::<ops::ReportPreserve>(client, args)),
        Request::ReportList(args) => Box::pin(unary::<ops::ReportList>(client, args)),
        Request::ReportRead(args) => Box::pin(unary::<ops::ReportRead>(client, args)),
        Request::ThreadCreate(args) => Box::pin(unary::<ops::ThreadCreate>(client, args)),
        Request::ThreadList(args) => Box::pin(unary::<ops::ThreadList>(client, args)),
        Request::ThreadFollow(args) => Box::pin(unary::<ops::ThreadFollow>(client, args)),
        Request::ThreadUnfollow(args) => Box::pin(unary::<ops::ThreadUnfollow>(client, args)),
        Request::TemplateList(args) => Box::pin(unary::<ops::TemplateList>(client, args)),
        Request::TemplateGet(args) => Box::pin(unary::<ops::TemplateGet>(client, args)),
        Request::TemplateApply(args) => Box::pin(unary::<ops::TemplateApply>(client, args)),
        Request::AdapterStatus(args) => Box::pin(unary::<ops::AdapterStatus>(client, args)),
        Request::AdapterHooks(args) => Box::pin(unary::<ops::AdapterHooks>(client, args)),
        Request::InboxHook(args) => Box::pin(unary::<ops::InboxHook>(client, args)),
        Request::InboxPresented(args) => Box::pin(unary::<ops::InboxPresented>(client, args)),
        Request::Dm(args) => Box::pin(unary::<ops::Dm>(client, args)),
        Request::Pair(args) => Box::pin(unary::<ops::Pair>(client, args)),
        Request::Join(args) => Box::pin(unary::<ops::Join>(client, args)),
        Request::JoinApprove(args) => Box::pin(unary::<ops::JoinApprove>(client, args)),
        Request::MessageSend(args) => Box::pin(unary::<ops::MessageSend>(client, args)),
        Request::MessageRead(args) => Box::pin(unary::<ops::MessageRead>(client, args)),
        Request::MessageEdit(args) => Box::pin(unary::<ops::MessageEdit>(client, args)),
        Request::MessageCrossPost(args) => Box::pin(unary::<ops::MessageCrossPost>(client, args)),
        Request::MessageSearch(args) => Box::pin(unary::<ops::MessageSearch>(client, args)),
        Request::AttachmentRead(args) => Box::pin(unary::<ops::AttachmentRead>(client, args)),
        Request::Inbox(args) => Box::pin(unary::<ops::Inbox>(client, args)),
        Request::InboxWatch(args) => Box::pin(stream::<ops::InboxWatch>(client, args)),
        Request::Ack(args) => Box::pin(unary::<ops::Ack>(client, args)),
        Request::RequestSubmit(args) => Box::pin(unary::<ops::RequestSubmit>(client, args)),
        Request::RequestGet(args) => Box::pin(unary::<ops::RequestGet>(client, args)),
        Request::RequestCancel(args) => Box::pin(unary::<ops::RequestCancel>(client, args)),
        Request::RequestDispute(args) => Box::pin(unary::<ops::RequestDispute>(client, args)),
        Request::RequestResolve(args) => Box::pin(unary::<ops::RequestResolve>(client, args)),
        Request::OutboxRedrive(args) => Box::pin(unary::<ops::OutboxRedrive>(client, args)),
        Request::OutboxDrop(args) => Box::pin(unary::<ops::OutboxDrop>(client, args)),
        Request::RequestRedrive(args) => Box::pin(unary::<ops::RequestRedrive>(client, args)),
        Request::Claim(args) => Box::pin(unary::<ops::Claim>(client, args)),
        Request::ClaimRenew(args) => Box::pin(unary::<ops::ClaimRenew>(client, args)),
        Request::ClaimRelease(args) => Box::pin(unary::<ops::ClaimRelease>(client, args)),
        Request::Result(args) => Box::pin(unary::<ops::Result>(client, args)),
        Request::Accept(args) => Box::pin(unary::<ops::Accept>(client, args)),
        Request::Approve(args) => Box::pin(unary::<ops::Approve>(client, args)),
        Request::Confirm(args) => Box::pin(unary::<ops::Confirm>(client, args)),
        Request::ProposalGet(args) => Box::pin(unary::<ops::ProposalGet>(client, args)),
        Request::Reconcile(args) => Box::pin(unary::<ops::Reconcile>(client, args)),
        Request::DefectReport(args) => Box::pin(unary::<ops::DefectReport>(client, args)),
        Request::ReactionSend(args) => Box::pin(unary::<ops::ReactionSend>(client, args)),
        Request::ProgressSend(args) => Box::pin(unary::<ops::ProgressSend>(client, args)),
        Request::Explain(args) => Box::pin(unary::<ops::Explain>(client, args)),
        Request::SecurityAnswer(args) => Box::pin(unary::<ops::SecurityAnswer>(client, args)),
        Request::Preflight(args) => Box::pin(unary::<ops::Preflight>(client, args)),
        Request::Rehearse(args) => Box::pin(unary::<ops::Rehearse>(client, args)),
        Request::RoleList(args) => Box::pin(unary::<ops::RoleList>(client, args)),
        Request::RoleGet(args) => Box::pin(unary::<ops::RoleGet>(client, args)),
        Request::RoleCreate(args) => Box::pin(unary::<ops::RoleCreate>(client, args)),
        Request::RoleEdit(args) => Box::pin(unary::<ops::RoleEdit>(client, args)),
        Request::RoleReplaceAuthority(args) => {
            Box::pin(unary::<ops::RoleReplaceAuthority>(client, args))
        }
        Request::GrantIssue(args) => Box::pin(unary::<ops::GrantIssue>(client, args)),
        Request::GrantRevoke(args) => Box::pin(unary::<ops::GrantRevoke>(client, args)),
        Request::GrantList(args) => Box::pin(unary::<ops::GrantList>(client, args)),
        Request::AuthorityGet(args) => Box::pin(unary::<ops::AuthorityGet>(client, args)),
        Request::AuthoritySet(args) => Box::pin(unary::<ops::AuthoritySet>(client, args)),
        Request::ConsentBrokerFilter(args) => {
            Box::pin(unary::<ops::ConsentBrokerFilter>(client, args))
        }
        Request::CapabilityWithdraw(args) => {
            Box::pin(unary::<ops::CapabilityWithdraw>(client, args))
        }
        Request::ConsentList(args) => Box::pin(unary::<ops::ConsentList>(client, args)),
        Request::ConsentNarrow(args) => Box::pin(unary::<ops::ConsentNarrow>(client, args)),
        Request::ConsentLoosen(args) => Box::pin(unary::<ops::ConsentLoosen>(client, args)),
        Request::ConsentReplace(args) => Box::pin(unary::<ops::ConsentReplace>(client, args)),
        Request::ConsentBridgeOptIn(args) => {
            Box::pin(unary::<ops::ConsentBridgeOptIn>(client, args))
        }
        Request::ConsentWithdraw(args) => Box::pin(unary::<ops::ConsentWithdraw>(client, args)),
        Request::ConsentAnswer(args) => Box::pin(unary::<ops::ConsentAnswer>(client, args)),
        Request::ConsentDerivativeRelax(args) => {
            Box::pin(unary::<ops::ConsentDerivativeRelax>(client, args))
        }
        Request::ControllerGet(args) => Box::pin(unary::<ops::ControllerGet>(client, args)),
        Request::ControllerChange(args) => Box::pin(unary::<ops::ControllerChange>(client, args)),
        Request::ControllerVeto(args) => Box::pin(unary::<ops::ControllerVeto>(client, args)),
        Request::ControllerRevert(args) => Box::pin(unary::<ops::ControllerRevert>(client, args)),
        Request::CustodianGet(args) => Box::pin(unary::<ops::CustodianGet>(client, args)),
        Request::CustodianRotate(args) => Box::pin(unary::<ops::CustodianRotate>(client, args)),
        Request::OrgRootGet(args) => Box::pin(unary::<ops::OrgRootGet>(client, args)),
        Request::OrgRootApply(args) => Box::pin(unary::<ops::OrgRootApply>(client, args)),
        Request::IdentityVeto(args) => Box::pin(unary::<ops::IdentityVeto>(client, args)),
        Request::LinkCreate(args) => Box::pin(unary::<ops::LinkCreate>(client, args)),
        Request::LinkGet(args) => Box::pin(unary::<ops::LinkGet>(client, args)),
        Request::LinkList(args) => Box::pin(unary::<ops::LinkList>(client, args)),
        Request::LinkOpen(args) => Box::pin(unary::<ops::LinkOpen>(client, args)),
        Request::LinkRedeem(args) => Box::pin(unary::<ops::LinkRedeem>(client, args)),
        Request::LinkPost(args) => Box::pin(unary::<ops::LinkPost>(client, args)),
        Request::LinkRevoke(args) => Box::pin(unary::<ops::LinkRevoke>(client, args)),
        Request::Paste(args) => Box::pin(unary::<ops::Paste>(client, args)),
        Request::Locate(args) => Box::pin(unary::<ops::Locate>(client, args)),
        Request::LocatorResolve(args) => Box::pin(unary::<ops::LocatorResolve>(client, args)),
        Request::StateRead(args) => Box::pin(unary::<ops::StateRead>(client, args)),
        Request::StateWrite(args) => Box::pin(unary::<ops::StateWrite>(client, args)),
        Request::StateHistory(args) => Box::pin(unary::<ops::StateHistory>(client, args)),
        Request::StateWatch(args) => Box::pin(stream::<ops::StateWatch>(client, args)),
        Request::SecretPut(args) => Box::pin(unary::<ops::SecretPut>(client, args)),
        Request::SecretList(args) => Box::pin(unary::<ops::SecretList>(client, args)),
        Request::SecretGet(args) => Box::pin(unary::<ops::SecretGet>(client, args)),
        Request::SecretUse(args) => Box::pin(unary::<ops::SecretUse>(client, args)),
        Request::SecretRelay(args) => Box::pin(unary::<ops::SecretRelay>(client, args)),
        Request::SecretForward(args) => Box::pin(unary::<ops::SecretForward>(client, args)),
        Request::SecretBackup(args) => Box::pin(unary::<ops::SecretBackup>(client, args)),
        Request::SecretRestore(args) => Box::pin(unary::<ops::SecretRestore>(client, args)),
        Request::SecretReserve(args) => Box::pin(unary::<ops::SecretReserve>(client, args)),
        Request::SecretPolicy(args) => Box::pin(unary::<ops::SecretPolicy>(client, args)),
        Request::SecretRevoke(args) => Box::pin(unary::<ops::SecretRevoke>(client, args)),
        Request::SecretReveal(args) => Box::pin(unary::<ops::SecretReveal>(client, args)),
        Request::WebhookRegister(args) => Box::pin(unary::<ops::WebhookRegister>(client, args)),
        Request::WebhookGet(args) => Box::pin(unary::<ops::WebhookGet>(client, args)),
        Request::WebhookList(args) => Box::pin(unary::<ops::WebhookList>(client, args)),
        Request::WebhookRemove(args) => Box::pin(unary::<ops::WebhookRemove>(client, args)),
        Request::WebhookVerify(args) => Box::pin(unary::<ops::WebhookVerify>(client, args)),
        Request::WebhookRotate(args) => Box::pin(unary::<ops::WebhookRotate>(client, args)),
        Request::WebhookRedrive(args) => Box::pin(unary::<ops::WebhookRedrive>(client, args)),
        Request::BridgeAttach(args) => Box::pin(unary::<ops::BridgeAttach>(client, args)),
        Request::BridgeDetach(args) => Box::pin(unary::<ops::BridgeDetach>(client, args)),
        Request::BridgeList(args) => Box::pin(unary::<ops::BridgeList>(client, args)),
        Request::BridgeLink(args) => Box::pin(unary::<ops::BridgeLink>(client, args)),
        Request::BridgeConfirm(args) => Box::pin(unary::<ops::BridgeConfirm>(client, args)),
        Request::BridgeProposals(args) => Box::pin(unary::<ops::BridgeProposals>(client, args)),
        Request::ContactSet(args) => Box::pin(unary::<ops::ContactSet>(client, args)),
        Request::ContactList(args) => Box::pin(unary::<ops::ContactList>(client, args)),
        Request::NotifyAdd(args) => Box::pin(unary::<ops::NotifyAdd>(client, args)),
        Request::NotifyRemove(args) => Box::pin(unary::<ops::NotifyRemove>(client, args)),
        Request::NotifyList(args) => Box::pin(unary::<ops::NotifyList>(client, args)),
        Request::GatewayInstall(args) => Box::pin(unary::<ops::GatewayInstall>(client, args)),
        Request::GatewayExamine(args) => Box::pin(unary::<ops::GatewayExamine>(client, args)),
        Request::GatewayStart(args) => Box::pin(unary::<ops::GatewayStart>(client, args)),
        Request::GatewayStatus(args) => Box::pin(unary::<ops::GatewayStatus>(client, args)),
        Request::GatewayStop(args) => Box::pin(unary::<ops::GatewayStop>(client, args)),
        Request::DelegateCreate(args) => Box::pin(unary::<ops::DelegateCreate>(client, args)),
        Request::DelegateList(args) => Box::pin(unary::<ops::DelegateList>(client, args)),
        Request::DelegateRevoke(args) => Box::pin(unary::<ops::DelegateRevoke>(client, args)),
        Request::CallList(args) => Box::pin(unary::<ops::CallList>(client, args)),
        Request::CallStart(args) => Box::pin(unary::<ops::CallStart>(client, args)),
        Request::CallJoin(args) => Box::pin(unary::<ops::CallJoin>(client, args)),
        Request::CallLeave(args) => Box::pin(unary::<ops::CallLeave>(client, args)),
        Request::CallEnd(args) => Box::pin(unary::<ops::CallEnd>(client, args)),
        Request::CallMute(args) => Box::pin(unary::<ops::CallMute>(client, args)),
        Request::CallRecord(args) => Box::pin(unary::<ops::CallRecord>(client, args)),
        Request::CallMediaStatus(args) => Box::pin(unary::<ops::CallMediaStatus>(client, args)),
        Request::CallAudioWrite(args) => Box::pin(unary::<ops::CallAudioWrite>(client, args)),
        Request::CallAudioRead(args) => Box::pin(unary::<ops::CallAudioRead>(client, args)),
        Request::BlobWrite(args) => Box::pin(unary::<ops::BlobWrite>(client, args)),
        Request::BlobRead(args) => Box::pin(unary::<ops::BlobRead>(client, args)),
        Request::BlobRemove(args) => Box::pin(unary::<ops::BlobRemove>(client, args)),
        Request::BundleExport(args) => Box::pin(unary::<ops::BundleExport>(client, args)),
        Request::BundleImport(args) => Box::pin(unary::<ops::BundleImport>(client, args)),
        Request::ReminderSet(args) => Box::pin(unary::<ops::ReminderSet>(client, args)),
        Request::ReminderList(args) => Box::pin(unary::<ops::ReminderList>(client, args)),
        Request::NoticePost(args) => Box::pin(unary::<ops::NoticePost>(client, args)),
        Request::NoticeList(args) => Box::pin(unary::<ops::NoticeList>(client, args)),
        Request::Andon(args) => Box::pin(unary::<ops::Andon>(client, args)),
        Request::Interrupt(args) => Box::pin(unary::<ops::Interrupt>(client, args)),
        Request::Burn(args) => Box::pin(unary::<ops::Burn>(client, args)),
        Request::BurnOwnCopy(args) => Box::pin(unary::<ops::BurnOwnCopy>(client, args)),
        Request::MessageReshare(args) => Box::pin(unary::<ops::MessageReshare>(client, args)),
        Request::SpacePolicySetPadding(args) => {
            Box::pin(unary::<ops::SpacePolicySetPadding>(client, args))
        }
        Request::Checkpoint(args) => Box::pin(unary::<ops::Checkpoint>(client, args)),
        Request::Enroll(args) => Box::pin(unary::<ops::Enroll>(client, args)),
        Request::DeviceList(args) => Box::pin(unary::<ops::DeviceList>(client, args)),
        Request::DeviceGet(args) => Box::pin(unary::<ops::DeviceGet>(client, args)),
        Request::DeviceRevoke(args) => Box::pin(unary::<ops::DeviceRevoke>(client, args)),
        Request::AndonList(args) => Box::pin(unary::<ops::AndonList>(client, args)),
        Request::ConsentPublish(args) => Box::pin(unary::<ops::ConsentPublish>(client, args)),
        Request::DeviceAlerts(args) => Box::pin(unary::<ops::DeviceAlerts>(client, args)),
        Request::DeviceAcceptAlerts(args) => {
            Box::pin(unary::<ops::DeviceAcceptAlerts>(client, args))
        }
        Request::DeviceRotate(args) => Box::pin(unary::<ops::DeviceRotate>(client, args)),
        Request::KeyList(args) => Box::pin(unary::<ops::KeyList>(client, args)),
        Request::KeyBind(args) => Box::pin(unary::<ops::KeyBind>(client, args)),
        Request::KeyRevoke(args) => Box::pin(unary::<ops::KeyRevoke>(client, args)),
        Request::Recover(args) => Box::pin(unary::<ops::Recover>(client, args)),
        Request::Report(args) => Box::pin(unary::<ops::Report>(client, args)),
        Request::IntroductionSend(args) => Box::pin(unary::<ops::IntroductionSend>(client, args)),
        Request::JoinList(args) => Box::pin(unary::<ops::JoinList>(client, args)),
        Request::JoinGet(args) => Box::pin(unary::<ops::JoinGet>(client, args)),
        Request::SpaceAutoAdmit(args) => Box::pin(unary::<ops::SpaceAutoAdmit>(client, args)),
        Request::AvailabilityDeclare(args) => {
            Box::pin(unary::<ops::AvailabilityDeclare>(client, args))
        }
        Request::AvailabilityList(args) => Box::pin(unary::<ops::AvailabilityList>(client, args)),
        Request::DirectoryCard(args) => Box::pin(unary::<ops::DirectoryCard>(client, args)),
        Request::DirectoryList(args) => Box::pin(unary::<ops::DirectoryList>(client, args)),
        Request::DirectoryEdit(args) => Box::pin(unary::<ops::DirectoryEdit>(client, args)),
        Request::DirectoryUnlist(args) => Box::pin(unary::<ops::DirectoryUnlist>(client, args)),
        Request::AirlockList(args) => Box::pin(unary::<ops::AirlockList>(client, args)),
        Request::AirlockDecline(args) => Box::pin(unary::<ops::AirlockDecline>(client, args)),
        Request::ArchiveRead(args) => Box::pin(unary::<ops::ArchiveRead>(client, args)),
        Request::ArchiveRotate(args) => Box::pin(unary::<ops::ArchiveRotate>(client, args)),
        Request::BackupCreate(args) => Box::pin(unary::<ops::BackupCreate>(client, args)),
        Request::BackupRestore(args) => Box::pin(unary::<ops::BackupRestore>(client, args)),
        Request::BackupRead(args) => Box::pin(unary::<ops::BackupRead>(client, args)),
        Request::DirectorySearch(args) => Box::pin(unary::<ops::DirectorySearch>(client, args)),
        Request::HandleResolve(args) => Box::pin(unary::<ops::HandleResolve>(client, args)),
    }
}
async fn unary<O: Operation>(client: &LocalClient, args: O::Request) -> Value {
    serde_json::to_value(
        client
            .call::<O>(&args, Duration::from_secs(10))
            .await
            .unwrap(),
    )
    .unwrap()
}
async fn stream<O: StreamOperation>(client: &LocalClient, args: O::Request) -> Value {
    let mut stream = client
        .subscribe::<O>(&args, Duration::from_secs(10))
        .await
        .unwrap();
    let result = stream.next(Duration::from_secs(10)).await.unwrap().unwrap();
    assert!(
        stream
            .next(Duration::from_secs(10))
            .await
            .unwrap()
            .is_none()
    );
    serde_json::to_value(result).unwrap()
}
