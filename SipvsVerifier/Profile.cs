using System.Security.Cryptography;

namespace SipvsVerifier;

/// <summary>
/// Konštanty profilu XAdES_ZEPbp (menné priestory, podporované algoritmy, typy referencií).
/// </summary>
public static class Profile
{
    public const string DsNs = "http://www.w3.org/2000/09/xmldsig#";
    public const string XadesNs = "http://uri.etsi.org/01903/v1.3.2#";
    public const string AsicNs = "http://uri.etsi.org/02918/v1.2.1#";
    public const string XzepNs = "http://www.ditec.sk/ep/signature_formats/xades_zepbp/v1.0";

    // Kanonikalizácia
    public const string C14N = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315";
    public const string C14NWithComments = "http://www.w3.org/TR/2001/REC-xml-c14n-20010315#WithComments";
    public const string C14N11 = "http://www.w3.org/2006/12/xml-c14n11";
    public const string ExcC14N = "http://www.w3.org/2001/10/xml-exc-c14n#";
    public const string ExcC14NWithComments = "http://www.w3.org/2001/10/xml-exc-c14n#WithComments";

    // Typy referencií
    public const string TypeObject = "http://www.w3.org/2000/09/xmldsig#Object";
    public const string TypeSignatureProperties = "http://www.w3.org/2000/09/xmldsig#SignatureProperties";
    public const string TypeSignedProperties = "http://uri.etsi.org/01903#SignedProperties";

    /// <summary>ds:CanonicalizationMethod – podporované algoritmy podľa XAdES_ZEPbp.</summary>
    public static readonly HashSet<string> CanonicalizationMethods = [C14N, C14N11, ExcC14N];

    /// <summary>ds:Transform v referenciách – povolené sú iba kanonikalizačné algoritmy.</summary>
    public static readonly HashSet<string> TransformMethods = [C14N, C14N11, ExcC14N];

    /// <summary>ds:SignatureMethod – podporované algoritmy podľa XAdES_ZEPbp.</summary>
    public static readonly Dictionary<string, HashAlgorithmName> SignatureMethods = new()
    {
        ["http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"] = HashAlgorithmName.SHA256,
        ["http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"] = HashAlgorithmName.SHA384,
        ["http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"] = HashAlgorithmName.SHA512,
    };

    /// <summary>ds:DigestMethod – podporované algoritmy podľa XAdES_ZEPbp.</summary>
    public static readonly Dictionary<string, HashAlgorithmName> DigestMethods = new()
    {
        ["http://www.w3.org/2001/04/xmlenc#sha256"] = HashAlgorithmName.SHA256,
        ["http://www.w3.org/2001/04/xmldsig-more#sha384"] = HashAlgorithmName.SHA384,
        ["http://www.w3.org/2001/04/xmlenc#sha512"] = HashAlgorithmName.SHA512,
    };

    /// <summary>OID hašovacích algoritmov, ktoré sa môžu vyskytnúť v MessageImprint časovej pečiatky.</summary>
    public static readonly Dictionary<string, HashAlgorithmName> HashOids = new()
    {
        ["1.3.14.3.2.26"] = HashAlgorithmName.SHA1,
        ["2.16.840.1.101.3.4.2.1"] = HashAlgorithmName.SHA256,
        ["2.16.840.1.101.3.4.2.2"] = HashAlgorithmName.SHA384,
        ["2.16.840.1.101.3.4.2.3"] = HashAlgorithmName.SHA512,
    };

    /// <summary>Znenie pravidiel z dokumentu OvereniePodpisu.doc – vypisuje sa pri chybe.</summary>
    public static readonly Dictionary<string, string> RuleTexts = new()
    {
        ["1a"] = "Súbor s podpisom musí obsahovať element SignatureVersion z namespace podľa profilu XADES_ZEPbp a element Signature musí mať atribút xmlns:ds.",
        ["1b"] = "Súbor s podpisom musí v elemente XAdESSignatures obsahovať správny atribút xmlns:asic.",
        ["2a"] = "Kontrola obsahu ds:SignatureMethod a ds:CanonicalizationMethod – musia obsahovať URI niektorého z podporovaných algoritmov pre dané elementy podľa profilu XAdES_ZEPbp.",
        ["2b"] = "Kontrola obsahu ds:Transforms a ds:DigestMethod vo všetkých referenciách v ds:SignedInfo – musia obsahovať URI niektorého z podporovaných algoritmov podľa profilu XAdES_ZEPbp.",
        ["2c"] = "Overenie ostatných elementov profilu XAdES_ZEPbp, ktoré prináležia do špecifikácie XML Signature.",
        ["3a"] = "Overenie platnosti podpisového certifikátu dokumentu voči času T z časovej pečiatky a voči platnému poslednému CRL.",
        ["4a"] = "Overenie platnosti podpisového certifikátu časovej pečiatky voči času UtcNow a voči platnému poslednému CRL.",
        ["4b"] = "Overenie MessageImprint z časovej pečiatky voči podpisu ds:SignatureValue.",
        ["5a"] = "Dereferencovanie URI, kanonikalizácia referencovaných objektov (iba ak je uvedená kanonikalizačná metóda v referencii) a overenie hodnôt odtlačkov ds:DigestValue.",
        ["5b"] = "Kanonikalizácia ds:SignedInfo a overenie hodnoty ds:SignatureValue pomocou pripojeného podpisového certifikátu v ds:KeyInfo.",
    };

    public static bool IsXzepNamespace(string ns) => ns == XzepNs || ns == XzepNs + "/";

    public static byte[] Hash(HashAlgorithmName algorithm, byte[] data)
    {
        if (algorithm == HashAlgorithmName.SHA1) return SHA1.HashData(data);
        if (algorithm == HashAlgorithmName.SHA256) return SHA256.HashData(data);
        if (algorithm == HashAlgorithmName.SHA384) return SHA384.HashData(data);
        if (algorithm == HashAlgorithmName.SHA512) return SHA512.HashData(data);
        throw new NotSupportedException($"Nepodporovaný hašovací algoritmus {algorithm.Name}.");
    }
}
