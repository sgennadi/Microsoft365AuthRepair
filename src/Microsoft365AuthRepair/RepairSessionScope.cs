namespace Microsoft365AuthRepair;

// Positive observations only, not a complete session census. Explorer may
// be absent, inaccessible or use a custom shell. No session is terminated.
internal enum RepairSessionObservation { Unverified, NotObserved, CurrentShellConflict, SameUserOtherSession }

internal static class RepairSessionScope
{
    internal static bool Conflict(RepairSessionObservation observation) =>
        observation is RepairSessionObservation.CurrentShellConflict or RepairSessionObservation.SameUserOtherSession;

    internal static RepairSessionObservation Classify(int session, string sid, Dictionary<int, HashSet<string>> shells)
    {
        if (session <= 0 || string.IsNullOrWhiteSpace(sid)) return RepairSessionObservation.Unverified;
        if (shells.TryGetValue(session, out var owners) && owners.Count != 0 &&
            (owners.Count != 1 || !owners.Contains(sid, StringComparer.OrdinalIgnoreCase)))
            return RepairSessionObservation.CurrentShellConflict;
        return shells.Any(x => x.Key > 0 && x.Key != session && x.Value.Contains(sid, StringComparer.OrdinalIgnoreCase))
            ? RepairSessionObservation.SameUserOtherSession : RepairSessionObservation.NotObserved;
    }

    internal static RepairSessionObservation Capture()
    {
        try
        {
            int session = Identity.SessionId();
            string sid = Identity.CurrentSid();
            var observation = Classify(session, sid, Native.FindExplorerSessions());
            return session == Identity.SessionId() && string.Equals(sid, Identity.CurrentSid(), StringComparison.OrdinalIgnoreCase)
                ? observation : RepairSessionObservation.Unverified;
        }
        catch (Exception ex) when (ex is not OutOfMemoryException) { return RepairSessionObservation.Unverified; }
    }

    internal static string Summary(RepairSessionObservation observation) => observation switch
    {
        RepairSessionObservation.CurrentShellConflict => UpdateUiText.T(
            "Conflicting Explorer owner observed in this session. Review the affected user before repair.",
            "Обнаружен конфликт владельца Explorer в текущем сеансе. Проверьте пользователя до ремонта.",
            "נמצא בעלים סותר של Explorer בהפעלה זו. בדוק את המשתמש לפני תיקון."),
        RepairSessionObservation.SameUserOtherSession => UpdateUiText.T(
            "The same Windows user has an observed Explorer shell in another session. Identity data may be shared; review both sessions with IT before repair.",
            "У этого пользователя обнаружен Explorer в другом сеансе. Данные авторизации могут быть общими; проверьте оба сеанса с IT до ремонта.",
            "נמצא Explorer של אותו משתמש בהפעלה אחרת. נתוני זהות עשויים להיות משותפים; בדוק את שתי ההפעלות עם IT לפני תיקון."),
        RepairSessionObservation.NotObserved => UpdateUiText.T(
            "No conflicting Explorer owner observed. Session isolation is not verified.",
            "Конфликт владельцев Explorer не обнаружен. Изоляция сеансов не подтверждена.",
            "לא נצפה בעלים סותר של Explorer. בידוד הפעלות לא אומת."),
        _ => UpdateUiText.T("Session observation unavailable; isolation is unverified.",
            "Данные о сеансах недоступны; изоляция не подтверждена.", "תצפית הפעלות אינה זמינה; בידוד לא אומת.")
    };

    internal static void RequireNoObservedConflict()
    {
        // Preserve the original native worker refusal on a failed top-level
        // enumeration. Only the display probe turns it into unverified data.
        var observation = Classify(Identity.SessionId(), Identity.CurrentSid(), Native.FindExplorerSessions());
        if (observation == RepairSessionObservation.Unverified)
            throw new InvalidOperationException("Current process user/session unavailable.");
        if (Conflict(observation)) throw new InvalidOperationException(
            "Conflicting current or parallel same-user Explorer shell observed. Review Windows sessions before repair.");
    }

    internal static bool SelfTest()
    {
        const string own = "S-1-5-21-1-2-3-1001", other = "S-1-5-21-1-2-3-1002";
        HashSet<string> Owners(params string[] ids) => new(ids, StringComparer.OrdinalIgnoreCase);
        var distinct = new Dictionary<int, HashSet<string>> { [1] = Owners(own), [2] = Owners(other) };
        var parallel = new Dictionary<int, HashSet<string>>(distinct) { [3] = Owners(own) };
        var mixed = new Dictionary<int, HashSet<string>>(parallel) { [1] = Owners(own, other) };
        return Classify(1, own, distinct) == RepairSessionObservation.NotObserved &&
            Classify(1, own, parallel) == RepairSessionObservation.SameUserOtherSession &&
            Classify(1, own, mixed) == RepairSessionObservation.CurrentShellConflict &&
            Classify(1, other, distinct) == RepairSessionObservation.CurrentShellConflict &&
            Classify(1, own, new()) == RepairSessionObservation.NotObserved &&
            Classify(0, own, parallel) == RepairSessionObservation.Unverified &&
            !Conflict(RepairSessionObservation.Unverified) && !Conflict(RepairSessionObservation.NotObserved) &&
            Conflict(RepairSessionObservation.CurrentShellConflict) && Conflict(RepairSessionObservation.SameUserOtherSession);
    }
}
