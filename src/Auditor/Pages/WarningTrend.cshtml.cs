namespace Auditor.Pages;

public sealed class WarningTrendModel(ProfileState state, AuditorOptions options, AuditStore store) : AuditPeriodPage(state, options, store);
