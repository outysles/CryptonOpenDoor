using System.Net;
using System.Text;
using System.Text.RegularExpressions;

namespace Crypton.OpenDoor.Core;

public sealed record Report(IReadOnlyList<PortRow> Rows, IReadOnlyList<Notice> Notices, DateTime TakenAt, bool IsDemo);

public static partial class ReportWriter
{
    [GeneratedRegex(@"(^(?=[\t\r\n])|(?:^|[,;\t\r\n])(?=[\s""]*[=+\-@＝＋－＠]))")]
    private static partial Regex FormulaStart();

    /// <summary>
    /// Her hücre tırnaklanır; formül başlatabilecek karakterin önüne ' konur. Ayracı virgül olan Excel
    /// hücreyi içindeki virgülden böldüğü için hücre içindeki ayraçlardan sonrasına da bakılır; aradaki tırnak ve boşluk formülü durdurmaz.
    /// </summary>
    internal static string CsvCell(string? s)
    {
        s = FormulaStart().Replace(s ?? "", "$1'");
        return "\"" + s.Replace("\"", "\"\"") + "\"";
    }

    public static string ToCsv(Report report)
    {
        var sb = new StringBuilder();
        void Line(params string?[] cells) => sb.Append(string.Join(";", cells.Select(CsvCell))).Append("\r\n");
        Line("Kaynak", "Sonuç", "Kapı", "Protokol", "Ne için?", "Program", "Program yolu", "Yayıncı", "Adres", "Kural türü", "Kural", "Neden?", "Ne yapmalı?", "Geçici UDP");
        foreach (var r in report.Rows)
            Line(report.IsDemo ? "Örnek veri" : "Bu bilgisayar", r.KindText, r.PortText, r.Protocol, r.Purpose, r.ProgramName, r.ProgramPath ?? "Okunamadı", r.Publisher ?? "Okunamadı",
                r.AddressText, r.RuleName == null ? "" : r.RuleLabel, r.RuleName, r.Reason, r.Advice, r.IsEphemeral ? "Evet" : "");
        Line("Tarama", report.TakenAt.ToString("dd.MM.yyyy HH:mm"));
        foreach (var n in report.Notices) Line("Uyarı", n.Title, n.Text);
        foreach (var limit in Texts.Limits) Line("Not", limit);
        return sb.ToString();
    }

    public static string ToHtml(Report report)
    {
        static string H(string? s) => WebUtility.HtmlEncode(s ?? "");
        var sb = new StringBuilder();
        sb.AppendLine("<!DOCTYPE html><html lang=\"tr\"><head><meta charset=\"utf-8\"><title>Crypton OpenDoor raporu</title>");
        sb.AppendLine("<style>body{background:#121315;color:#E6E8EC;font-family:Segoe UI,sans-serif;margin:24px}h1{color:#A6FF00}table{border-collapse:collapse;width:100%;font-size:13px}" +
                      "th,td{border-bottom:1px solid #30333A;padding:6px 8px;text-align:left;vertical-align:top}th{background:#222428;color:#9CA1AA}td{overflow-wrap:anywhere}" +
                      ".Allowed,.demo{color:#FFC04D;font-weight:600}.Uncertain{color:#8AB4D8}.critical{color:#FF6B5E}.note,li{color:#9CA1AA}</style></head><body>");
        sb.AppendLine("<h1>Crypton OpenDoor raporu</h1>");
        if (report.IsDemo) sb.AppendLine("<p class=\"demo\">Örnek veri: bu rapor gerçek bir bilgisayarı göstermez.</p>");
        sb.AppendLine($"<p>Tarama: {report.TakenAt:dd.MM.yyyy HH:mm}. " +
                      H(string.Join(", ", Enum.GetValues<PortKind>().Select(k => $"{Texts.Kind(k)}: {report.Rows.Count(r => r.Kind == k)}"))) + "</p>");
        foreach (var n in report.Notices) sb.AppendLine($"<p{(n.IsCritical ? " class=\"critical\"" : "")}><b>{H(n.Title)}.</b> {H(n.Text)}</p>");
        sb.AppendLine("<h2>Bilmeniz gerekenler</h2><ul>");
        foreach (var limit in Texts.Limits) sb.AppendLine($"<li>{H(limit)}</li>");
        sb.AppendLine("</ul><table><tr><th>Sonuç</th><th>Kapı</th><th>Program</th><th>Adres</th><th>Neden?</th><th>Ne yapmalı?</th></tr>");
        foreach (var r in report.Rows)
            sb.AppendLine($"<tr><td class=\"{r.Kind}\">{H(r.KindText)}</td><td><b>{H(r.PortText)} {H(r.Protocol)}</b><br>{H(r.Purpose)}<br><span class=\"note\">{H(r.Guide)}</span></td>" +
                          $"<td>{H(r.ProgramName)}<br><span class=\"note\">{H(r.ProgramPath ?? "Yolu okunamadı")}<br>Yayıncı: {H(r.Publisher ?? "Okunamadı")}</span></td><td>{H(r.AddressText)}</td>" +
                          $"<td>{H(r.Reason)}{(r.RuleName == null ? "" : $"<br><span class=\"note\">{H(r.RuleLabel)}: {H(r.RuleName)}</span>")}</td><td>{H(r.Advice)}</td></tr>");
        sb.AppendLine("</table></body></html>");
        return sb.ToString();
    }

    /// <summary>Uzantı .csv ise CSV, değilse HTML yazar.</summary>
    public static void Write(Report report, string path) => File.WriteAllText(path,
        Path.GetExtension(path).Equals(".csv", StringComparison.OrdinalIgnoreCase) ? ToCsv(report) : ToHtml(report), new UTF8Encoding(true));
}
