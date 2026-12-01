using System.Security.Cryptography.Xml;
using System.Xml;

namespace SipvsVerifier;

/// <summary>
/// Rozsah menných priestorov predkov, ktoré sa pri kanonikalizácii podstromu doplnia na jeho koreň.
/// </summary>
public enum NamespaceScope
{
    /// <summary>Všetky predkovia až po koreň dokumentu (vrátane asic:XAdESSignatures) – štandardné správanie C14N.</summary>
    Document,

    /// <summary>Iba predkovia po ds:Signature – podpis vypočítaný ešte pred vložením do ASiC obálky.</summary>
    Signature
}

public static class XmlCanonicalizer
{
    private const string XmlnsNs = "http://www.w3.org/2000/xmlns/";

    /// <summary>
    /// Načíta XML. XmlReader.Create (na rozdiel od XmlDocument.Load(Stream)) normalizuje CRLF -> LF,
    /// inak by sa CR v base64 hodnotách kanonikalizoval ako "&amp;#xD;" a odtlačky by nesedeli.
    /// </summary>
    public static XmlDocument LoadXml(byte[] bytes)
    {
        var doc = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        using var stream = new MemoryStream(bytes);
        using var reader = XmlReader.Create(stream, new XmlReaderSettings
        {
            DtdProcessing = DtdProcessing.Prohibit,
            XmlResolver = null
        });
        doc.Load(reader);
        return doc;
    }

    /// <summary>
    /// Kanonikalizuje element (podstrom) ako node-set. Element sa skopíruje do samostatného dokumentu
    /// a na jeho koreň sa doplnia deklarácie menných priestorov zdedené od predkov (podľa <paramref name="scope"/>),
    /// takže výsledok zodpovedá kanonikalizácii podstromu v pôvodnom dokumente.
    /// </summary>
    public static byte[] CanonicalizeElement(XmlElement element, string algorithm, NamespaceScope scope)
    {
        var isolated = new XmlDocument { PreserveWhitespace = true, XmlResolver = null };
        var copy = (XmlElement)isolated.ImportNode(element, deep: true);
        isolated.AppendChild(copy);

        foreach (var (prefix, uri) in InheritedNamespaces(element, scope))
        {
            var attribute = prefix.Length == 0
                ? isolated.CreateAttribute(string.Empty, "xmlns", XmlnsNs)
                : isolated.CreateAttribute("xmlns", prefix, XmlnsNs);
            attribute.Value = uri;
            copy.Attributes.Append(attribute);
        }

        return CanonicalizeDocument(isolated, algorithm);
    }

    /// <summary>Kanonikalizuje celý XML dokument zadaný ako bajty (napr. podpísaný súbor z kontajnera).</summary>
    public static byte[] CanonicalizeDocument(byte[] xml, string algorithm) =>
        CanonicalizeDocument(LoadXml(xml), algorithm);

    public static byte[] CanonicalizeDocument(XmlDocument document, string algorithm)
    {
        Transform transform = algorithm switch
        {
            // C14N 1.1 nie je v .NET implementovaná; pre bežné dokumenty (bez xml:id/xml:base dedenia) je výstup zhodný s C14N 1.0
            Profile.C14N or Profile.C14N11 => new XmlDsigC14NTransform(false),
            Profile.C14NWithComments => new XmlDsigC14NTransform(true),
            Profile.ExcC14N => new XmlDsigExcC14NTransform(false),
            Profile.ExcC14NWithComments => new XmlDsigExcC14NTransform(true),
            _ => throw new NotSupportedException($"Nepodporovaný kanonikalizačný algoritmus '{algorithm}'.")
        };

        transform.LoadInput(document);
        using var output = (Stream)transform.GetOutput(typeof(Stream));
        using var memory = new MemoryStream();
        output.CopyTo(memory);
        return memory.ToArray();
    }

    private static IEnumerable<(string Prefix, string Uri)> InheritedNamespaces(XmlElement element, NamespaceScope scope)
    {
        var result = new Dictionary<string, string>();
        if (scope == NamespaceScope.Signature && IsDsSignature(element))
            return [];

        var declaredOnElement = element.Attributes.Cast<XmlAttribute>()
            .Where(a => a.NamespaceURI == XmlnsNs)
            .Select(PrefixOf)
            .ToHashSet();

        for (var node = element.ParentNode as XmlElement; node != null; node = node.ParentNode as XmlElement)
        {
            foreach (XmlAttribute attribute in node.Attributes)
            {
                if (attribute.NamespaceURI != XmlnsNs) continue;
                var prefix = PrefixOf(attribute);
                if (prefix == "xml" || declaredOnElement.Contains(prefix)) continue;
                result.TryAdd(prefix, attribute.Value); // bližší predok má prednosť
            }

            if (scope == NamespaceScope.Signature && IsDsSignature(node))
                break;
        }

        // xmlns="" (zrušenie default namespace) sa na koreň nekopíruje
        return result.Where(kv => !(kv.Key.Length == 0 && kv.Value.Length == 0))
            .Select(kv => (kv.Key, kv.Value));
    }

    private static string PrefixOf(XmlAttribute namespaceDeclaration) =>
        namespaceDeclaration.Prefix == "xmlns" ? namespaceDeclaration.LocalName : string.Empty;

    private static bool IsDsSignature(XmlElement element) =>
        element.LocalName == "Signature" && element.NamespaceURI == Profile.DsNs;
}
