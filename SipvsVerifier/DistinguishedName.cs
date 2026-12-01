using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace SipvsVerifier;

/// <summary>
/// Porovnanie X.500 mien (napr. ds:X509IssuerName / ds:X509SubjectName s hodnotami v certifikáte).
/// Textová podoba mena sa líši podľa nástroja (poradie RDN, "G=" vs "GN=", "OID.2.5.4.97=", úvodzovky),
/// preto sa obe strany prevedú na zoradený zoznam dvojíc OID=hodnota.
/// </summary>
public static class DistinguishedName
{
    private static readonly Dictionary<string, string> Aliases = new(StringComparer.OrdinalIgnoreCase)
    {
        ["CN"] = "2.5.4.3",
        ["SN"] = "2.5.4.4", ["SURNAME"] = "2.5.4.4",
        ["SERIALNUMBER"] = "2.5.4.5",
        ["C"] = "2.5.4.6",
        ["L"] = "2.5.4.7",
        ["S"] = "2.5.4.8", ["ST"] = "2.5.4.8",
        ["STREET"] = "2.5.4.9",
        ["O"] = "2.5.4.10",
        ["OU"] = "2.5.4.11",
        ["T"] = "2.5.4.12", ["TITLE"] = "2.5.4.12",
        ["DESCRIPTION"] = "2.5.4.13",
        ["POSTALCODE"] = "2.5.4.17",
        ["G"] = "2.5.4.42", ["GN"] = "2.5.4.42", ["GIVENNAME"] = "2.5.4.42",
        ["I"] = "2.5.4.43", ["INITIALS"] = "2.5.4.43",
        ["PSEUDONYM"] = "2.5.4.65",
        ["ORGANIZATIONIDENTIFIER"] = "2.5.4.97",
        ["E"] = "1.2.840.113549.1.9.1", ["EMAIL"] = "1.2.840.113549.1.9.1", ["EMAILADDRESS"] = "1.2.840.113549.1.9.1",
        ["DC"] = "0.9.2342.19200300.100.1.25",
        ["UID"] = "0.9.2342.19200300.100.1.1",
    };

    public static bool Matches(string text, X500DistinguishedName name) =>
        FromString(text).SequenceEqual(FromName(name));

    public static bool AreEqual(X500DistinguishedName a, X500DistinguishedName b) =>
        a.RawData.AsSpan().SequenceEqual(b.RawData) || FromName(a).SequenceEqual(FromName(b));

    private static List<string> FromName(X500DistinguishedName name)
    {
        var list = new List<string>();
        foreach (var rdn in name.EnumerateRelativeDistinguishedNames())
        {
            if (rdn.HasMultipleElements)
                return FromString(name.Name); // viachodnotové RDN – záložné porovnanie cez text
            list.Add(Key(rdn.GetSingleElementType().Value ?? "", rdn.GetSingleElementValue() ?? ""));
        }
        list.Sort(StringComparer.Ordinal);
        return list;
    }

    private static List<string> FromString(string text)
    {
        var list = new List<string>();
        foreach (var part in SplitComponents(text))
        {
            var index = part.IndexOf('=');
            if (index <= 0) continue;
            var type = part[..index].Trim();
            var value = Unescape(part[(index + 1)..].Trim());
            list.Add(Key(ResolveType(type), value));
        }
        list.Sort(StringComparer.Ordinal);
        return list;
    }

    private static string Key(string oid, string value) =>
        oid + "=" + string.Join(' ', value.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)).ToUpperInvariant();

    private static string ResolveType(string type)
    {
        if (type.StartsWith("OID.", StringComparison.OrdinalIgnoreCase)) return type[4..];
        if (type.Length > 0 && type.All(c => char.IsDigit(c) || c == '.')) return type;
        return Aliases.TryGetValue(type, out var oid) ? oid : type.ToUpperInvariant();
    }

    private static IEnumerable<string> SplitComponents(string text)
    {
        var current = new StringBuilder();
        var quoted = false;
        for (var i = 0; i < text.Length; i++)
        {
            var c = text[i];
            if (c == '\\' && i + 1 < text.Length)
            {
                current.Append(c).Append(text[++i]);
                continue;
            }
            if (c == '"') quoted = !quoted;
            if (!quoted && (c == ',' || c == ';' || c == '+'))
            {
                yield return current.ToString();
                current.Clear();
                continue;
            }
            current.Append(c);
        }
        yield return current.ToString();
    }

    private static string Unescape(string value)
    {
        if (value.Length >= 2 && value[0] == '"' && value[^1] == '"')
            value = value[1..^1].Replace("\"\"", "\"");

        // \XX = bajt v hex (UTF-8), \c = znak c
        var result = new StringBuilder();
        var pending = new List<byte>();
        void Flush()
        {
            if (pending.Count == 0) return;
            result.Append(Encoding.UTF8.GetString(pending.ToArray()));
            pending.Clear();
        }

        for (var i = 0; i < value.Length; i++)
        {
            if (value[i] == '\\' && i + 2 < value.Length && Uri.IsHexDigit(value[i + 1]) && Uri.IsHexDigit(value[i + 2]))
            {
                pending.Add(Convert.ToByte(value.Substring(i + 1, 2), 16));
                i += 2;
                continue;
            }
            Flush();
            if (value[i] == '\\' && i + 1 < value.Length) i++;
            result.Append(value[i]);
        }
        Flush();
        return result.ToString();
    }
}
