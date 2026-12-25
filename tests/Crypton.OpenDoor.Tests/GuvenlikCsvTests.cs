using System.Text;
using Crypton.OpenDoor.Core;

namespace Crypton.OpenDoor.Tests;

/// <summary>Ayracı virgül olan Excel satırı başka yerden böler; bölünen parça da formül başlatamamalı.</summary>
public class GuvenlikCsvTests
{
    [Theory]
    [InlineData("=1+1")]
    [InlineData("x,=1+1")]
    [InlineData("x,\"=1+1,y")]        // tırnak ikilenince boş tırnak + formül olur
    [InlineData("x,\" \"=1+1,y")]
    [InlineData("x;\"@SUM(1)")]
    [InlineData("\uFF1D1+1")]         // tam genişlikte =
    public void Hicbir_ayracla_formul_cikmaz(string name)
    {
        var line = ReportWriter.CsvCell("a") + ";" + ReportWriter.CsvCell(name) + ";" + ReportWriter.CsvCell("b");
        foreach (var separator in new[] { ',', ';', '\t' })
            Assert.All(Split(line, separator), f => Assert.DoesNotContain(f.TrimStart().Take(1), c => "=+-@\uFF1D".Contains(c)));
    }

    /// <summary>Excel gibi: baştaki tırnak metni açar, kapandıktan sonrası olduğu gibi eklenir.</summary>
    private static List<string> Split(string line, char separator)
    {
        var fields = new List<string>();
        var field = new StringBuilder();
        bool quoted = false, start = true;
        for (var i = 0; i < line.Length; i++)
        {
            var c = line[i];
            if (quoted && c == '"' && i + 1 < line.Length && line[i + 1] == '"') { field.Append('"'); i++; }
            else if (quoted && c == '"') quoted = false;
            else if (!quoted && start && c == '"') { quoted = true; start = false; }
            else if (!quoted && c == separator) { fields.Add(field.ToString()); field.Clear(); start = true; }
            else { field.Append(c); start = false; }
        }
        fields.Add(field.ToString());
        return fields;
    }
}
