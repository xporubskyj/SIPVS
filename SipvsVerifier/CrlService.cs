using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace SipvsVerifier;

/// <summary>Načítaný CRL (Certificate Revocation List).</summary>
public sealed class Crl
{
    public required X500DistinguishedName Issuer { get; init; }
    public required DateTime ThisUpdate { get; init; }
    public DateTime? NextUpdate { get; init; }
    public required Dictionary<BigInteger, DateTime> Revoked { get; init; }
    public required string Source { get; init; }

    /// <summary>Vráti dátum zrušenia certifikátu, alebo null ak certifikát v CRL nie je.</summary>
    public DateTime? GetRevocationDate(X509Certificate2 certificate) =>
        Revoked.TryGetValue(SerialOf(certificate), out var date) ? date : null;

    public static BigInteger SerialOf(X509Certificate2 certificate) =>
        BigInteger.Parse("0" + certificate.SerialNumber, System.Globalization.NumberStyles.HexNumber);

    /// <summary>
    /// CertificateList ::= SEQUENCE { tbsCertList, signatureAlgorithm, signatureValue }
    /// TBSCertList ::= SEQUENCE { version?, signature, issuer, thisUpdate, nextUpdate?, revokedCertificates?, crlExtensions? }
    /// </summary>
    public static Crl Parse(byte[] data, string source)
    {
        data = FromPemIfNeeded(data);
        var reader = new AsnReader(data, AsnEncodingRules.BER);
        var certificateList = reader.ReadSequence();
        var tbs = certificateList.ReadSequence();

        if (tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Integer))
            tbs.ReadInteger(); // version
        tbs.ReadSequence(); // signature AlgorithmIdentifier
        var issuer = new X500DistinguishedName(tbs.ReadEncodedValue().ToArray());
        var thisUpdate = ReadTime(tbs);

        DateTime? nextUpdate = null;
        if (tbs.HasData && IsTime(tbs.PeekTag()))
            nextUpdate = ReadTime(tbs);

        var revoked = new Dictionary<BigInteger, DateTime>();
        if (tbs.HasData && tbs.PeekTag().HasSameClassAndValue(Asn1Tag.Sequence))
        {
            var entries = tbs.ReadSequence();
            while (entries.HasData)
            {
                var entry = entries.ReadSequence();
                var serial = entry.ReadInteger();
                var revocationDate = ReadTime(entry);
                revoked.TryAdd(serial, revocationDate); // crlEntryExtensions ignorujeme
            }
        }

        return new Crl
        {
            Issuer = issuer,
            ThisUpdate = thisUpdate,
            NextUpdate = nextUpdate,
            Revoked = revoked,
            Source = source
        };
    }

    private static bool IsTime(Asn1Tag tag) =>
        tag.HasSameClassAndValue(Asn1Tag.UtcTime) || tag.HasSameClassAndValue(Asn1Tag.GeneralizedTime);

    private static DateTime ReadTime(AsnReader reader) =>
        reader.PeekTag().HasSameClassAndValue(Asn1Tag.UtcTime)
            ? reader.ReadUtcTime().UtcDateTime
            : reader.ReadGeneralizedTime().UtcDateTime;

    private static byte[] FromPemIfNeeded(byte[] data)
    {
        const string header = "-----BEGIN X509 CRL-----";
        const string footer = "-----END X509 CRL-----";
        if (data.Length == 0 || data[0] != (byte)'-') return data;
        var text = Encoding.ASCII.GetString(data);
        var start = text.IndexOf(header, StringComparison.Ordinal);
        var end = text.IndexOf(footer, StringComparison.Ordinal);
        if (start < 0 || end < 0) return data;
        return Convert.FromBase64String(text[(start + header.Length)..end]);
    }
}

public sealed class CrlUnavailableException(string message) : Exception(message);

/// <summary>
/// Získa posledný CRL pre certifikát: stiahne ho z distribučného bodu (rozšírenie CRL Distribution Points
/// v certifikáte). Ak sa stiahnuť nedá, skúsi lokálne súbory *.crl v priečinku "crl".
/// </summary>
public sealed class CrlService
{
    private const string CrlDistributionPointsOid = "2.5.29.31";
    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(30) };

    private readonly Dictionary<string, Crl> _cache = new(StringComparer.Ordinal);
    private readonly string[] _localDirectories;

    public CrlService(params string[] localDirectories)
    {
        _localDirectories = localDirectories;
    }

    public async Task<Crl> GetCrlAsync(X509Certificate2 certificate)
    {
        var errors = new List<string>();
        var urls = GetDistributionPoints(certificate)
            .Where(u => u.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ||
                        u.StartsWith("https://", StringComparison.OrdinalIgnoreCase))
            .OrderBy(u => u.StartsWith("http://", StringComparison.OrdinalIgnoreCase) ? 0 : 1)
            .ToList();

        foreach (var url in urls)
        {
            if (_cache.TryGetValue(url, out var cached))
                return cached;
            try
            {
                var crl = Crl.Parse(await Http.GetByteArrayAsync(url), url);
                if (!DistinguishedName.AreEqual(crl.Issuer, certificate.IssuerName))
                {
                    errors.Add($"{url}: CRL vydal '{crl.Issuer.Name}', nie vydavateľ certifikátu");
                    continue;
                }
                _cache[url] = crl;
                return crl;
            }
            catch (Exception e)
            {
                errors.Add($"{url}: {e.Message}");
            }
        }

        var local = FindLocalCrl(certificate);
        if (local != null)
            return local;

        if (urls.Count == 0)
            errors.Add("certifikát neobsahuje HTTP distribučný bod CRL");
        errors.Add("v priečinku 'crl' sa nenašiel CRL vydavateľa " + certificate.Issuer);
        throw new CrlUnavailableException(string.Join("; ", errors));
    }

    private Crl? FindLocalCrl(X509Certificate2 certificate)
    {
        Crl? best = null;
        foreach (var directory in _localDirectories.Where(Directory.Exists).Distinct())
        {
            foreach (var file in Directory.EnumerateFiles(directory, "*.crl"))
            {
                try
                {
                    var crl = Crl.Parse(File.ReadAllBytes(file), file);
                    if (DistinguishedName.AreEqual(crl.Issuer, certificate.IssuerName) &&
                        (best == null || crl.ThisUpdate > best.ThisUpdate))
                        best = crl;
                }
                catch (Exception)
                {
                    // nečitateľný súbor preskočíme
                }
            }
        }
        return best;
    }

    /// <summary>
    /// CRLDistributionPoints ::= SEQUENCE OF DistributionPoint
    /// DistributionPoint ::= SEQUENCE { distributionPoint [0] DistributionPointName OPTIONAL, ... }
    /// DistributionPointName ::= CHOICE { fullName [0] GeneralNames, ... }
    /// GeneralName: uniformResourceIdentifier [6] IA5String
    /// </summary>
    public static List<string> GetDistributionPoints(X509Certificate2 certificate)
    {
        var result = new List<string>();
        var extension = certificate.Extensions[CrlDistributionPointsOid];
        if (extension == null) return result;

        var context0 = new Asn1Tag(TagClass.ContextSpecific, 0);
        var context6 = new Asn1Tag(TagClass.ContextSpecific, 6);
        try
        {
            var points = new AsnReader(extension.RawData, AsnEncodingRules.BER).ReadSequence();
            while (points.HasData)
            {
                var point = points.ReadSequence();
                if (!point.HasData || !point.PeekTag().HasSameClassAndValue(context0)) continue;
                var pointName = point.ReadSequence(context0);
                if (!pointName.HasData || !pointName.PeekTag().HasSameClassAndValue(context0)) continue;
                var fullName = pointName.ReadSequence(context0);
                while (fullName.HasData)
                {
                    if (fullName.PeekTag().HasSameClassAndValue(context6))
                        result.Add(fullName.ReadCharacterString(UniversalTagNumber.IA5String, context6));
                    else
                        fullName.ReadEncodedValue();
                }
            }
        }
        catch (AsnContentException)
        {
            // poškodené rozšírenie – vrátime to, čo sa podarilo načítať
        }
        return result;
    }
}
