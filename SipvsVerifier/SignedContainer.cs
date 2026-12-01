using System.IO.Compression;
using System.Xml;

namespace SipvsVerifier;

/// <summary>Súbor s podpisom načítaný zo vstupu (ASiC-E kontajner alebo samostatný XML súbor).</summary>
public sealed class SignedContainer
{
    public required bool IsAsic { get; init; }

    /// <summary>Všetky súbory v kontajneri (cesta -> obsah).</summary>
    public required Dictionary<string, byte[]> Files { get; init; }

    /// <summary>Súbory s podpismi (META-INF/signatures*.xml), resp. samotný XML súbor.</summary>
    public required List<(string Name, XmlDocument Document)> SignatureDocuments { get; init; }

    public static SignedContainer Load(string path)
    {
        var bytes = File.ReadAllBytes(path);
        var isZip = bytes.Length > 4 && bytes[0] == 'P' && bytes[1] == 'K' && bytes[2] == 3 && bytes[3] == 4;

        if (!isZip)
        {
            return new SignedContainer
            {
                IsAsic = false,
                Files = new Dictionary<string, byte[]>(StringComparer.Ordinal),
                SignatureDocuments = [(Path.GetFileName(path), ParseSignatureXml(bytes, Path.GetFileName(path)))]
            };
        }

        var files = new Dictionary<string, byte[]>(StringComparer.Ordinal);
        try
        {
            using var zip = new ZipArchive(new MemoryStream(bytes), ZipArchiveMode.Read);
            foreach (var entry in zip.Entries)
            {
                if (entry.FullName.EndsWith('/')) continue; // priečinok
                using var stream = entry.Open();
                using var memory = new MemoryStream();
                stream.CopyTo(memory);
                files[entry.FullName] = memory.ToArray();
            }
        }
        catch (InvalidDataException e)
        {
            throw new VerificationException("1b", $"Súbor nie je platný ASiC kontajner (ZIP): {e.Message}");
        }

        var signatureNames = files.Keys
            .Where(IsSignatureFile)
            .OrderBy(n => n, StringComparer.Ordinal)
            .ToList();
        if (signatureNames.Count == 0)
            throw new VerificationException("1a", "ASiC kontajner neobsahuje súbor s podpisom (META-INF/signatures*.xml).");

        return new SignedContainer
        {
            IsAsic = true,
            Files = files,
            SignatureDocuments = signatureNames.Select(n => (n, ParseSignatureXml(files[n], n))).ToList()
        };
    }

    /// <summary>
    /// Nájde súbor v kontajneri, na ktorý odkazuje URI referencie. Vráti null, ak URI neodkazuje na súbor
    /// (prázdne URI, "#id") alebo ak taký súbor v kontajneri nie je.
    /// </summary>
    public string? ResolveFile(string uri)
    {
        if (string.IsNullOrEmpty(uri) || uri.StartsWith('#')) return null;

        string name;
        try
        {
            name = Uri.UnescapeDataString(uri);
        }
        catch (UriFormatException)
        {
            return null;
        }
        while (name.StartsWith("./", StringComparison.Ordinal)) name = name[2..];
        name = name.TrimStart('/');

        return Files.ContainsKey(name) && !name.StartsWith("META-INF/", StringComparison.Ordinal) ? name : null;
    }

    private static bool IsSignatureFile(string name) =>
        name.StartsWith("META-INF/", StringComparison.Ordinal) &&
        name.EndsWith(".xml", StringComparison.OrdinalIgnoreCase) &&
        Path.GetFileName(name).Contains("signatures", StringComparison.OrdinalIgnoreCase);

    private static XmlDocument ParseSignatureXml(byte[] bytes, string name)
    {
        try
        {
            return XmlCanonicalizer.LoadXml(bytes);
        }
        catch (XmlException e)
        {
            throw new VerificationException("1a", $"Súbor s podpisom '{name}' nie je korektný XML dokument: {e.Message}");
        }
    }
}
