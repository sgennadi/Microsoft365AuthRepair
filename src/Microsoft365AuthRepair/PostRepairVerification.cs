namespace Microsoft365AuthRepair;

// Derived at display time from the existing fixed-category history. No new
// collection, writes, cloud verification, eligibility or repair commands.
internal enum PostRepairCoverage
{
    Invalid, CompletionUnverified, MissingBefore, MissingAfter, PartialAfter,
    JoinChanged, Comparable
}
internal enum PostRepairDirection
{
    FavorableChange, AdverseChange, AdverseUnchanged, PreferredUnchanged, NotComparable, NotApplicable
}
internal enum PostRepairFieldGroup { Identity, Prerequisites, Application, Licensing }
internal sealed record PostRepairField(string Key, PostRepairFieldGroup Group, PostRepairDirection Direction);
internal sealed record PostRepairAssessment(PostRepairCoverage Coverage, PostRepairField[] Fields)
{
    internal string Format()
    {
        var lines = new List<string>
        {
            PostRepairVerification.T("POST-REPAIR VERIFICATION — local evidence",
                "ПРОВЕРКА ПОСЛЕ РЕМОНТА — локальные признаки", "אימות לאחר תיקון — ממצאים מקומיים"),
            Coverage switch
            {
                PostRepairCoverage.Invalid => PostRepairVerification.T(
                    "Record or timestamps are invalid; no directional comparison.",
                    "Запись или время некорректны; оценка изменений невозможна.",
                    "הרשומה או הזמנים אינם תקינים; אין השוואת כיוון."),
                PostRepairCoverage.CompletionUnverified => PostRepairVerification.T(
                    "Operation completion is not recorded; do not evaluate its effect.",
                    "Завершение операции не зафиксировано; эффект не оценивается.",
                    "סיום הפעולה לא תועד; אין להעריך השפעה."),
                PostRepairCoverage.MissingBefore => PostRepairVerification.T(
                    "No complete recent baseline; changes cannot be attributed.",
                    "Нет полной недавней исходной проверки; изменения не сопоставлены.",
                    "אין בדיקת בסיס מלאה ועדכנית; לא ניתן להשוות שינויים."),
                PostRepairCoverage.MissingAfter => PostRepairVerification.T(
                    "Run Check after the operation; no post-check is recorded.",
                    "Выполните Check после операции; повторная проверка не записана.",
                    "בצע Check לאחר הפעולה; לא תועדה בדיקה חוזרת."),
                PostRepairCoverage.PartialAfter => PostRepairVerification.T(
                    "Post-check is partial. Repeat Check; unknown data is not a fault.",
                    "Повторная проверка неполная. Повторите Check; неизвестный результат не означает неисправность.",
                    "הבדיקה החוזרת חלקית. חזור על Check; תוצאה לא ידועה אינה תקלה."),
                PostRepairCoverage.JoinChanged => PostRepairVerification.T(
                    "Recorded Windows domain or Entra join state changed. Review the device context; do not compare identity health across it.",
                    "Изменилось состояние присоединения к AD или Entra. Проверьте контекст устройства; не сравнивайте исправность авторизации между этими состояниями.",
                    "מצב הצירוף לדומיין או Entra השתנה. בדוק את הקשר המכשיר; אין להשוות תקינות זהות בין המצבים."),
                _ => PostRepairVerification.T(
                    "Compare selected recorded local states, not the success of cloud sign-in or the cause of a change.",
                    "Сопоставляются выбранные локальные состояния, а не успешность входа в облако или причина изменения.",
                    "מושווים מצבים מקומיים נבחרים, לא הצלחת כניסה לענן או סיבת שינוי.")
            }
        };
        foreach (var group in Enum.GetValues<PostRepairFieldGroup>())
        {
            var fields = Fields.Where(x => x.Group == group).ToArray();
            if (fields.Length == 0) continue;
            lines.Add(group switch
            {
                PostRepairFieldGroup.Identity => PostRepairVerification.T("Identity observations:", "Признаки авторизации:", "ממצאי זהות:"),
                PostRepairFieldGroup.Prerequisites => PostRepairVerification.T("Separate prerequisites:", "Отдельные предпосылки:", "תנאים מקדימים נפרדים:"),
                PostRepairFieldGroup.Application => PostRepairVerification.T("Selected application package:", "Пакет выбранного приложения:", "חבילת היישום שנבחר:"),
                _ => PostRepairVerification.T("Separate Office licensing:", "Отдельно лицензирование Office:", "רישוי Office נפרד:")
            });
            foreach (var field in fields)
                lines.Add("  " + field.Key + ": " + PostRepairVerification.DirectionText(field.Direction));
        }
        lines.Add(PostRepairVerification.T(
            "A favorable local change does not prove repair effectiveness. Verify the actual affected app with the intended account. No Windows Hello, BitLocker, join, licensing or synchronization outcome is inferred.",
            "Положительное локальное изменение не доказывает эффективность ремонта. Проверьте проблемное приложение с нужным аккаунтом. Результат Windows Hello, BitLocker, присоединения, лицензирования или синхронизации не выводится из ремонта.",
            "שינוי מקומי חיובי אינו הוכחה ליעילות התיקון. אמת את היישום המושפע עם החשבון המתאים. אין להסיק תוצאות Windows Hello, BitLocker, צירוף, רישוי או סנכרון מהתיקון."));
        return string.Join(Environment.NewLine, lines);
    }
}

internal static class PostRepairVerification
{
    internal static string T(string en, string ru, string he) => UpdateUiText.T(en, ru, he);
    internal static string DirectionText(PostRepairDirection direction) => direction switch
    {
        PostRepairDirection.FavorableChange => T("Changed toward expected state", "Изменилось в ожидаемую сторону", "השתנה לכיוון המצב הצפוי"),
        PostRepairDirection.AdverseChange => T("New adverse observation", "Новый отрицательный признак", "ממצא שלילי חדש"),
        PostRepairDirection.AdverseUnchanged => T("Adverse observation remains", "Отрицательный признак сохранился", "ממצא שלילי נותר"),
        PostRepairDirection.PreferredUnchanged => T("Expected observation unchanged", "Ожидаемый признак без изменений", "ממצא צפוי ללא שינוי"),
        PostRepairDirection.NotApplicable => T("Not applicable to recorded context", "Не применимо к записанному контексту", "לא ישים בהקשר המתועד"),
        _ => T("Not comparable", "Несопоставимо", "לא ניתן להשוואה")
    };

    internal static PostRepairAssessment Analyze(RepairComparison row, DateTimeOffset now)
    {
        PostRepairAssessment Empty(PostRepairCoverage coverage) => new(coverage, []);
        if (now == default || !LocalRepairHistory.Valid(row) ||
            new DateTimeOffset?[] { row.StartedUtc, row.FinishedUtc, row.Before?.CapturedUtc,
                row.After?.CapturedUtc, row.ReportedUtc, row.FirstFailureReportedUtc }
                .Any(x => x is { } t && (t == default || t > now)))
            return Empty(PostRepairCoverage.Invalid);
        if (row.Result == RepairComparisonResult.Running)
            return Empty(PostRepairCoverage.CompletionUnverified);
        if (row.Before is not { Complete: true } before)
            return Empty(PostRepairCoverage.MissingBefore);
        if (row.After is not { } after)
            return Empty(PostRepairCoverage.MissingAfter);
        if (!after.Complete)
            return Empty(PostRepairCoverage.PartialAfter);

        bool JoinChanged(string key) => before.Value(key) is ("YES" or "NO") &&
            after.Value(key) is ("YES" or "NO") && before.Value(key) != after.Value(key);
        if (JoinChanged("AzureAdJoined") || JoinChanged("DomainJoined"))
            return Empty(PostRepairCoverage.JoinChanged);

        var fields = new List<PostRepairField>();
        void Compare(string key, PostRepairFieldGroup group, string preferred, string adverse, bool applicable = true, bool knownContext = true)
        {
            var a = before.Value(key);
            var b = after.Value(key);
            var direction = !knownContext ? PostRepairDirection.NotComparable :
                !applicable ? PostRepairDirection.NotApplicable :
                (a != preferred && a != adverse || b != preferred && b != adverse) ? PostRepairDirection.NotComparable :
                a == adverse ? b == preferred ? PostRepairDirection.FavorableChange : PostRepairDirection.AdverseUnchanged :
                b == adverse ? PostRepairDirection.AdverseChange : PostRepairDirection.PreferredUnchanged;
            fields.Add(new(key, group, direction));
        }
        bool Both(string key, string value) => before.Value(key) == value && after.Value(key) == value;

        Compare("BrokerPlugin", PostRepairFieldGroup.Identity, "PRESENT", "MISSING");
        Compare("WamDefaultSet", PostRepairFieldGroup.Identity, "YES", "NO");
        // A missing PRT is not an adverse finding for an unjoined PC.
        // Do not use PRT/device trust/key direction if join is unverified.
        bool joined = Both("AzureAdJoined", "YES");
        bool unjoined = Both("AzureAdJoined", "NO");
        foreach (var (key, good, bad) in new[]
        {
            ("AzureAdPrt", "YES", "NO"), ("DeviceAuthStatus", "SUCCESS", "FAILED"),
            ("EntraDeviceKey", "VERIFIED", "REVIEW")
        })
            Compare(key, PostRepairFieldGroup.Identity, good, bad, joined, joined || unjoined);

        Compare("MicrosoftLoginHTTPS", PostRepairFieldGroup.Prerequisites, "YES", "NO");
        Compare("ClockAlignment", PostRepairFieldGroup.Prerequisites, "YES", "NO");
        Compare("AppxDeploymentRestricted", PostRepairFieldGroup.Prerequisites, "NO", "YES");
        Compare("CoreWamServices", PostRepairFieldGroup.Prerequisites, "NO_BLOCKING_CONFIG", "REVIEW");
        Compare("TpmReady", PostRepairFieldGroup.Prerequisites, "YES", "NO",
            Both("TpmPresent", "YES"), Both("TpmPresent", "YES") || Both("TpmPresent", "NO"));

        // Only package status of the originally selected app. Absence or
        // installation of an optional app is not an identity-health outcome.
        string? package = row.TargetApplication switch
        {
            SignInApplication.NewOutlook => "NewOutlook",
            SignInApplication.Teams => "NewTeams",
            _ => null
        };
        if (package is not null)
            Compare(package + "PackageStatus", PostRepairFieldGroup.Application, "OK", "ATTENTION",
                knownContext: Both(package, "PRESENT"));
        Compare("OfficeActivation", PostRepairFieldGroup.Licensing, "VERIFIED", "REVIEW",
            Both("OfficeInstalled", "YES"), Both("OfficeInstalled", "YES") || Both("OfficeInstalled", "NO"));
        // BitLocker protection OFF lacks volume conversion context here;
        // WebView2 NOT_DETECTED is not proven absence, and Windows Hello
        // provisioning is not a sign-in test. Leave those in the raw table.
        return new(PostRepairCoverage.Comparable, fields.ToArray());
    }

    internal static bool SelfTest()
    {
        var sample = RepairComparison.Sample();
        var now = sample.After!.CapturedUtc.AddMinutes(10);
        RepairComparisonSnapshot Set(RepairComparisonSnapshot snapshot, params (string Key, string Value)[] entries)
        {
            var states = snapshot.States.ToDictionary(x => x.Key, x => x.Value, StringComparer.Ordinal);
            foreach (var (key, value) in entries) states[key] = value;
            return snapshot with { States = states };
        }
        PostRepairAssessment Run(RepairComparison row) => Analyze(row, now);
        var basic = Run(sample);
        PostRepairDirection? Direction(PostRepairAssessment a, string key) =>
            a.Fields.SingleOrDefault(x => x.Key == key)?.Direction;
        var joined = sample with
        {
            Before = Set(sample.Before!, ("AzureAdJoined", "YES"), ("AzureAdPrt", "NO"),
                ("DeviceAuthStatus", "SUCCESS"), ("EntraDeviceKey", "REVIEW"),
                ("MicrosoftLoginHTTPS", "NO"), ("TpmPresent", "YES"), ("TpmReady", "NO"),
                ("OfficeInstalled", "YES"), ("OfficeActivation", "REVIEW"),
                ("NewTeams", "PRESENT"), ("NewTeamsPackageStatus", "ATTENTION")),
            After = Set(sample.After!, ("AzureAdJoined", "YES"), ("AzureAdPrt", "YES"),
                ("DeviceAuthStatus", "FAILED"), ("EntraDeviceKey", "UNKNOWN"),
                ("MicrosoftLoginHTTPS", "NO"), ("TpmPresent", "YES"), ("TpmReady", "YES"),
                ("OfficeInstalled", "YES"), ("OfficeActivation", "VERIFIED"),
                ("NewTeams", "PRESENT"), ("NewTeamsPackageStatus", "OK")),
            TargetApplication = SignInApplication.Teams
        };
        var result = Run(joined);
        var unjoined = joined with
        {
            Before = Set(joined.Before!, ("AzureAdJoined", "NO")),
            After = Set(joined.After!, ("AzureAdJoined", "NO"), ("AzureAdPrt", "NO"))
        };
        var failed = joined with { Result = RepairComparisonResult.Failed };
        var report = joined.TryReportApplication(SignInApplication.Teams, SignInTrial.Fails, now.AddMinutes(-1))!;
        var working = report.TryReportApplication(SignInApplication.Teams, SignInTrial.Works, now)!;
        var legacy = joined.Before!.States.Where(x => RepairComparisonSnapshot.LegacyFields.Contains(x.Key))
            .ToDictionary(x => x.Key, x => x.Value, StringComparer.Ordinal);

        if (basic.Coverage != PostRepairCoverage.Comparable ||
            Direction(basic, "BrokerPlugin") != PostRepairDirection.FavorableChange ||
            Direction(basic, "WamDefaultSet") != PostRepairDirection.FavorableChange ||
            Direction(basic, "AzureAdPrt") != PostRepairDirection.NotComparable ||
            Direction(result, "AzureAdPrt") != PostRepairDirection.FavorableChange ||
            Direction(result, "DeviceAuthStatus") != PostRepairDirection.AdverseChange ||
            Direction(result, "EntraDeviceKey") != PostRepairDirection.NotComparable ||
            Direction(result, "MicrosoftLoginHTTPS") != PostRepairDirection.AdverseUnchanged ||
            Direction(result, "TpmReady") != PostRepairDirection.FavorableChange ||
            Direction(result, "NewTeamsPackageStatus") != PostRepairDirection.FavorableChange ||
            result.Fields.Single(x => x.Key == "OfficeActivation").Group != PostRepairFieldGroup.Licensing ||
            Direction(result, "OfficeActivation") != PostRepairDirection.FavorableChange ||
            Direction(Run(unjoined), "AzureAdPrt") != PostRepairDirection.NotApplicable ||
            Direction(Run(joined with { Before = joined.Before! with { States = legacy } }), "NewTeamsPackageStatus") != PostRepairDirection.NotComparable ||
            Direction(Run(joined with { TargetApplication = SignInApplication.Multiple }), "NewTeamsPackageStatus") is not null ||
            Direction(Run(joined with { After = Set(joined.After!, ("NewTeams", "NOT_REGISTERED"), ("NewTeamsPackageStatus", "UNKNOWN")) }), "NewTeamsPackageStatus") != PostRepairDirection.NotComparable ||
            result.Fields.Any(x => x.Key is "BitLockerProtection" or "NgcSet" or "WebView2Runtime") ||
            !Run(failed).Fields.SequenceEqual(result.Fields) ||
            !Run(report).Fields.SequenceEqual(result.Fields) || !Run(working).Fields.SequenceEqual(result.Fields) ||
            Run(joined with { After = Set(joined.After!, ("AzureAdJoined", "NO")) }).Coverage != PostRepairCoverage.JoinChanged ||
            Run(joined with { Before = null }).Coverage != PostRepairCoverage.MissingBefore ||
            Run(joined with { After = null }).Coverage != PostRepairCoverage.MissingAfter ||
            Run(joined with { After = joined.After! with { Complete = false } }).Coverage != PostRepairCoverage.PartialAfter ||
            Run(joined with { After = joined.After! with { CapturedUtc = now.AddTicks(1) } }).Coverage != PostRepairCoverage.Invalid ||
            Run(RepairComparison.Start(GuidedRepairKind.Reset, sample.RunId, sample.Before, sample.StartedUtc)).Coverage != PostRepairCoverage.CompletionUnverified ||
            Run(joined with { Before = Set(joined.Before!, ("BrokerPlugin", "private@example.test")) }).Coverage != PostRepairCoverage.Invalid ||
            Analyze(joined, sample.StartedUtc).Coverage != PostRepairCoverage.Invalid)
            return false;
        string old = UiStrings.Language;
        try
        {
            var texts = new HashSet<string>(StringComparer.Ordinal);
            foreach (var lang in new[] { "en", "ru", "he" })
            {
                UiStrings.Language = lang;
                string text = result.Format();
                if (!texts.Add(text) || text.Contains(joined.RunId, StringComparison.Ordinal) ||
                    text.Contains("private@example.test", StringComparison.Ordinal) ||
                    !text.Contains(DirectionText(PostRepairDirection.AdverseChange), StringComparison.Ordinal) ||
                    !text.Contains(DirectionText(PostRepairDirection.FavorableChange), StringComparison.Ordinal))
                    return false;
            }
        }
        finally { UiStrings.Language = old; }
        return true;
    }
}
