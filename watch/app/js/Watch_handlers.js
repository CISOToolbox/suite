// Handlers this page renders in data-click / data-change / data-input: the
// event dispatcher calls no other name (see _ctDeclareHandlers in
// cisotoolbox.js). tests/test_dispatch_allowlist.py fails on a missing one.
_ctDeclareHandlers([
    "_closeModal", "_logout", "_toggleSidebarMobile", "_watchAlertsBulkSetStatus",
    "_watchAlertsBulkToggle", "_watchAlertsBulkToggleAll", "addFinding", "addRecipientToScope", "addTargetToScope",
    "cancelEditTarget", "confirmCloseWithJustification", "confirmDeleteScope", "deleteFinding", "editFinding", "extractContextProducts", "forceSendDigest", "importContextFile", "onAlertSearch", "onRecipientInputChange",
    "openAlertDetail", "openCloseWithJustification", "openDigestBody", "openDigestPreview", "openScopeCreate", "openScopeCreateKind", "openScopeDetails",
    "removeRecipientFromScope", "removeTargetFromScope", "restoreTarget", "runAlertAnalysis", "runContextAnalysis", "runFeedNow", "saveFinding", "saveScope",
    "selectPanel", "setAlertFilter", "setAlertKev", "startEditTarget", "toggleTargetEnabled"
]);
