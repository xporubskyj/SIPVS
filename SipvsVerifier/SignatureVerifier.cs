using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Security.Cryptography.Pkcs;
using System.Security.Cryptography.X509Certificates;
using System.Xml;

namespace SipvsVerifier;

/// <summary>Chyba overenia – <see cref="Rule"/> je číslo pravidla z dokumentu OvereniePodpisu.doc (napr. "2b").</summary>
public sealed class VerificationException(string rule, string message) : Exception(message)
{
    public string Rule { get; } = rule;
}

public sealed record VerificationResult(
    string FileName,
    bool IsValid,
    string? Rule,
    string Message,
    IReadOnlyList<string> PassedChecks);

/// <summary>
/// Overenie podpisu XAdES-T (profil XAdES_ZEPbp) v ASiC-E kontajneri podľa dokumentu OvereniePodpisu.doc.
/// Kroky sa vykonávajú v poradí 1a → 5b; pri prvej chybe sa overovanie ukončí.
/// </summary>
public sealed class SignatureVerifier(CrlService crlService)
{
    private sealed record SignatureContext(
        SignedContainer Container,
        XmlElement Signature,
        XmlNamespaceManager Ns,
        List<string> Log)
    {
        public string Id => Signature.GetAttribute("Id");
    }

    public async Task<VerificationResult> VerifyFileAsync(string path)
    {
        var fileName = Path.GetFileName(path);
        var log = new List<string>();
        try
        {
            var container = SignedContainer.Load(path);
            var summary = new List<string>();

            foreach (var (name, document) in container.SignatureDocuments)
            {
                var signatures = VerifyDocumentProfile(document, name, log);
                foreach (var signature in signatures)
                {
                    var ns = CreateNamespaceManager(document);
                    var context = new SignatureContext(container, signature, ns, log);
                    var prefix = signatures.Count > 1 ? $"Podpis '{context.Id}': " : "";
                    try
                    {
                        summary.Add(await VerifySignatureAsync(context));
                    }
                    catch (VerificationException e) when (prefix.Length > 0)
                    {
                        throw new VerificationException(e.Rule, prefix + e.Message);
                    }
                }
            }

            return new VerificationResult(fileName, true, null, "Podpis je platný. " + string.Join(" ", summary), log);
        }
        catch (VerificationException e)
        {
            return new VerificationResult(fileName, false, e.Rule, e.Message, log);
        }
        catch (Exception e)
        {
            return new VerificationResult(fileName, false, null, $"Neočakávaná chyba: {e.Message}", log);
        }
    }

    // ------------------------------------------------------------------------------------------
    // 1. Overenie profilu podpisu
    // ------------------------------------------------------------------------------------------

    private static List<XmlElement> VerifyDocumentProfile(XmlDocument document, string name, List<string> log)
    {
        var root = document.DocumentElement
                   ?? throw new VerificationException("1a", $"Súbor s podpisom '{name}' je prázdny.");

        // 1a – element SignatureVersion z namespace profilu XAdES_ZEPbp
        var hasSignatureVersion = document.GetElementsByTagName("SignatureVersion", Profile.XzepNs).Count > 0 ||
                                  document.GetElementsByTagName("SignatureVersion", Profile.XzepNs + "/").Count > 0;
        if (!hasSignatureVersion)
            throw new VerificationException("1a",
                $"Súbor s podpisom neobsahuje element SignatureVersion z namespace profilu XAdES_ZEPbp ({Profile.XzepNs}).");

        var signatures = root.ChildNodes.OfType<XmlElement>().Where(e => e.LocalName == "Signature").ToList();
        if (root.LocalName == "Signature") signatures.Add(root);
        if (signatures.Count == 0)
            throw new VerificationException("1a", "Súbor s podpisom neobsahuje element ds:Signature.");

        // 1a – element Signature musí mať atribút xmlns:ds
        foreach (var signature in signatures)
        {
            var xmlnsDs = signature.GetAttribute("xmlns:ds");
            if (xmlnsDs != Profile.DsNs || signature.NamespaceURI != Profile.DsNs)
                throw new VerificationException("1a",
                    $"Element ds:Signature nemá atribút xmlns:ds s hodnotou {Profile.DsNs} " +
                    $"(nájdené: '{(signature.HasAttribute("xmlns:ds") ? xmlnsDs : "atribút chýba")}').");
        }
        log.Add("1a OK – SignatureVersion z namespace XAdES_ZEPbp, ds:Signature má xmlns:ds");

        // 1b – XAdESSignatures musí mať správny atribút xmlns:asic
        if (root.LocalName != "XAdESSignatures")
            throw new VerificationException("1b",
                $"Koreňový element súboru s podpisom musí byť asic:XAdESSignatures (nájdené '{root.Name}').");
        var xmlnsAsic = root.GetAttribute("xmlns:asic");
        if (xmlnsAsic != Profile.AsicNs)
            throw new VerificationException("1b",
                $"Element XAdESSignatures nemá správny atribút xmlns:asic – očakávané {Profile.AsicNs}, " +
                $"nájdené '{(root.HasAttribute("xmlns:asic") ? xmlnsAsic : "atribút chýba")}'.");
        log.Add("1b OK – XAdESSignatures má xmlns:asic=" + Profile.AsicNs);

        return signatures;
    }

    private async Task<string> VerifySignatureAsync(SignatureContext ctx)
    {
        var signedInfo = VerifyAlgorithms(ctx);                       // 2a
        var references = VerifyReferenceAlgorithms(ctx, signedInfo);  // 2b
        var certificate = VerifyProfileElements(ctx, references);     // 2c
        var token = await VerifySigningCertificateAsync(ctx, certificate); // 3a
        await VerifyTimestampAsync(ctx, token);                       // 4a, 4b
        VerifyReferenceDigests(ctx, references);                      // 5a
        VerifySignatureValue(ctx, signedInfo, certificate);           // 5b

        return $"Podpisovateľ: {certificate.GetNameInfo(X509NameType.SimpleName, false)}, " +
               $"čas T z časovej pečiatky: {token.TokenInfo.Timestamp.UtcDateTime:yyyy-MM-dd HH:mm:ss} UTC.";
    }

    // ------------------------------------------------------------------------------------------
    // 2. Overenie XML Signature
    // ------------------------------------------------------------------------------------------

    /// <summary>2a – ds:SignatureMethod a ds:CanonicalizationMethod.</summary>
    private static XmlElement VerifyAlgorithms(SignatureContext ctx)
    {
        var signedInfo = ctx.Signature.SelectSingleNode("ds:SignedInfo", ctx.Ns) as XmlElement
                         ?? throw new VerificationException("2a", "ds:Signature neobsahuje element ds:SignedInfo.");

        var signatureMethod = Attr(signedInfo.SelectSingleNode("ds:SignatureMethod", ctx.Ns), "Algorithm");
        if (signatureMethod == null)
            throw new VerificationException("2a", "ds:SignedInfo neobsahuje ds:SignatureMethod s atribútom Algorithm.");
        if (!Profile.SignatureMethods.ContainsKey(signatureMethod))
            throw new VerificationException("2a",
                $"ds:SignatureMethod obsahuje algoritmus '{signatureMethod}', ktorý nie je podporovaný profilom XAdES_ZEPbp.");

        var canonicalizationMethod = Attr(signedInfo.SelectSingleNode("ds:CanonicalizationMethod", ctx.Ns), "Algorithm");
        if (canonicalizationMethod == null)
            throw new VerificationException("2a", "ds:SignedInfo neobsahuje ds:CanonicalizationMethod s atribútom Algorithm.");
        if (!Profile.CanonicalizationMethods.Contains(canonicalizationMethod))
            throw new VerificationException("2a",
                $"ds:CanonicalizationMethod obsahuje algoritmus '{canonicalizationMethod}', ktorý nie je podporovaný profilom XAdES_ZEPbp.");

        ctx.Log.Add($"2a OK – SignatureMethod {signatureMethod}, CanonicalizationMethod {canonicalizationMethod}");
        return signedInfo;
    }

    /// <summary>2b – ds:Transforms a ds:DigestMethod vo všetkých referenciách v ds:SignedInfo.</summary>
    private static List<XmlElement> VerifyReferenceAlgorithms(SignatureContext ctx, XmlElement signedInfo)
    {
        var references = signedInfo.SelectNodes("ds:Reference", ctx.Ns)!.Cast<XmlElement>().ToList();
        if (references.Count == 0)
            throw new VerificationException("2b", "ds:SignedInfo neobsahuje žiadnu ds:Reference.");

        foreach (var reference in references)
        {
            CheckTransforms(ctx, reference, "2b");
            CheckDigestMethod(ctx, reference, "2b");
        }

        ctx.Log.Add($"2b OK – Transforms a DigestMethod v {references.Count} referenciách");
        return references;
    }

    /// <summary>2c – ostatné elementy profilu XAdES_ZEPbp patriace do XML Signature.</summary>
    private static X509Certificate2 VerifyProfileElements(SignatureContext ctx, List<XmlElement> references)
    {
        var signature = ctx.Signature;

        // ds:Signature – Id a xmlns:ds
        if (string.IsNullOrWhiteSpace(ctx.Id))
            throw new VerificationException("2c", "ds:Signature nemá atribút Id.");
        if (signature.GetAttribute("xmlns:ds") != Profile.DsNs)
            throw new VerificationException("2c", "ds:Signature nemá špecifikovaný namespace xmlns:ds.");

        // ds:SignatureValue – Id
        var signatureValue = signature.SelectSingleNode("ds:SignatureValue", ctx.Ns) as XmlElement
                             ?? throw new VerificationException("2c", "ds:Signature neobsahuje element ds:SignatureValue.");
        if (string.IsNullOrWhiteSpace(signatureValue.GetAttribute("Id")))
            throw new VerificationException("2c", "ds:SignatureValue nemá atribút Id.");

        // existencia referencií v ds:SignedInfo a hodnoty atribútov Id a Type
        var keyInfo = signature.SelectSingleNode("ds:KeyInfo", ctx.Ns) as XmlElement
                      ?? throw new VerificationException("2c", "ds:Signature neobsahuje element ds:KeyInfo.");
        var signatureProperties = signature.SelectSingleNode("ds:Object/ds:SignatureProperties", ctx.Ns) as XmlElement
                                  ?? throw new VerificationException("2c", "ds:Signature neobsahuje element ds:SignatureProperties.");
        var signedProperties = signature.SelectSingleNode("ds:Object/xades:QualifyingProperties/xades:SignedProperties", ctx.Ns) as XmlElement
                               ?? throw new VerificationException("2c", "ds:Signature neobsahuje element xades:SignedProperties.");

        var specialReferences = new List<XmlElement>
        {
            CheckReference(references, keyInfo, "ds:KeyInfo", Profile.TypeObject),
            CheckReference(references, signatureProperties, "ds:SignatureProperties", Profile.TypeSignatureProperties),
            CheckReference(references, signedProperties, "xades:SignedProperties", Profile.TypeSignedProperties)
        };

        var documentReferences = references.Where(r => !specialReferences.Contains(r)).ToList();
        foreach (var reference in documentReferences)
        {
            if (reference.HasAttribute("Type"))
                throw new VerificationException("2c",
                    $"Referencia '{Describe(reference)}' nesmie mať atribút Type (nájdené '{reference.GetAttribute("Type")}').");
        }

        // ds:KeyInfo
        var certificate = VerifyKeyInfo(ctx, keyInfo);

        // ds:SignatureProperties
        VerifySignatureProperties(ctx, signatureProperties);

        // referencie podpísaných dokumentov
        var dataObjectFormats = signedProperties
            .SelectNodes("xades:SignedDataObjectProperties/xades:DataObjectFormat", ctx.Ns)!
            .Cast<XmlElement>().ToList();

        foreach (var reference in documentReferences)
        {
            var uri = reference.GetAttribute("URI");
            var file = ctx.Container.ResolveFile(uri)
                       ?? throw new VerificationException("2c",
                           $"Referencia '{Describe(reference)}': URI '{uri}' sa neodkazuje na existujúci súbor v ASiC kontajneri.");

            CheckTransforms(ctx, reference, "2c");
            CheckDigestMethod(ctx, reference, "2c");

            var referenceId = reference.GetAttribute("Id");
            var format = string.IsNullOrEmpty(referenceId)
                ? null
                : dataObjectFormats.FirstOrDefault(f => f.GetAttribute("ObjectReference") == "#" + referenceId);
            if (format == null)
                throw new VerificationException("2c",
                    $"Podpísaný dokument '{file}' nemá príslušný xades:DataObjectFormat (ObjectReference=\"#{referenceId}\").");

            var mimeType = format.SelectSingleNode("xades:MimeType", ctx.Ns)?.InnerText.Trim();
            if (string.IsNullOrEmpty(mimeType))
                throw new VerificationException("2c",
                    $"Podpísaný dokument '{file}' nemá v xades:DataObjectFormat uvedený MIME type (xades:MimeType).");
        }

        ctx.Log.Add($"2c OK – Id atribúty, referencie a ich Type, KeyInfo, SignatureProperties, {documentReferences.Count} podpísané dokumenty");
        return certificate;
    }

    private static XmlElement CheckReference(List<XmlElement> references, XmlElement target, string name, string expectedType)
    {
        var id = target.GetAttribute("Id");
        if (string.IsNullOrWhiteSpace(id))
            throw new VerificationException("2c", $"{name} nemá atribút Id.");

        var reference = references.FirstOrDefault(r => r.GetAttribute("URI") == "#" + id)
                        ?? throw new VerificationException("2c",
                            $"ds:SignedInfo neobsahuje referenciu na {name} (URI=\"#{id}\").");

        if (string.IsNullOrWhiteSpace(reference.GetAttribute("Id")))
            throw new VerificationException("2c", $"Referencia na {name} (URI=\"#{id}\") nemá atribút Id.");

        var type = reference.GetAttribute("Type");
        if (type != expectedType)
            throw new VerificationException("2c",
                $"Referencia na {name} má nesprávny atribút Type – očakávané {expectedType}, nájdené '{type}'.");

        return reference;
    }

    private static X509Certificate2 VerifyKeyInfo(SignatureContext ctx, XmlElement keyInfo)
    {
        // Id je overené v CheckReference
        var x509Data = keyInfo.SelectSingleNode("ds:X509Data", ctx.Ns) as XmlElement
                       ?? throw new VerificationException("2c", "ds:KeyInfo neobsahuje element ds:X509Data.");

        var certificateNode = x509Data.SelectSingleNode("ds:X509Certificate", ctx.Ns);
        var issuerSerial = x509Data.SelectSingleNode("ds:X509IssuerSerial", ctx.Ns);
        var subjectName = x509Data.SelectSingleNode("ds:X509SubjectName", ctx.Ns);
        var missing = new[]
            {
                ("ds:X509Certificate", certificateNode),
                ("ds:X509IssuerSerial", issuerSerial),
                ("ds:X509SubjectName", subjectName)
            }
            .Where(x => x.Item2 == null).Select(x => x.Item1).ToList();
        if (missing.Count > 0)
            throw new VerificationException("2c",
                $"ds:X509Data musí obsahovať elementy ds:X509Certificate, ds:X509IssuerSerial a ds:X509SubjectName – chýba {string.Join(", ", missing)}.");

        X509Certificate2 certificate;
        try
        {
            certificate = new X509Certificate2(Convert.FromBase64String(certificateNode!.InnerText));
        }
        catch (Exception e) when (e is FormatException or CryptographicException)
        {
            throw new VerificationException("2c", $"ds:X509Certificate neobsahuje platný certifikát: {e.Message}");
        }

        var issuerName = issuerSerial!.SelectSingleNode("ds:X509IssuerName", ctx.Ns)?.InnerText.Trim() ?? "";
        var serialText = issuerSerial.SelectSingleNode("ds:X509SerialNumber", ctx.Ns)?.InnerText.Trim() ?? "";

        if (!DistinguishedName.Matches(issuerName, certificate.IssuerName))
            throw new VerificationException("2c",
                $"Hodnota ds:X509IssuerName '{issuerName}' nesúhlasí s vydavateľom v certifikáte '{certificate.Issuer}'.");

        if (!BigInteger.TryParse(serialText, out var serial) || serial != Crl.SerialOf(certificate))
            throw new VerificationException("2c",
                $"Hodnota ds:X509SerialNumber '{serialText}' nesúhlasí so sériovým číslom certifikátu ({Crl.SerialOf(certificate)}).");

        var subject = subjectName!.InnerText.Trim();
        if (!DistinguishedName.Matches(subject, certificate.SubjectName))
            throw new VerificationException("2c",
                $"Hodnota ds:X509SubjectName '{subject}' nesúhlasí so subjektom v certifikáte '{certificate.Subject}'.");

        return certificate;
    }

    private static void VerifySignatureProperties(SignatureContext ctx, XmlElement signatureProperties)
    {
        // Id je overené v CheckReference
        var properties = signatureProperties.SelectNodes("ds:SignatureProperty", ctx.Ns)!.Cast<XmlElement>().ToList();

        foreach (var name in new[] { "SignatureVersion", "ProductInfos" })
        {
            var property = properties.FirstOrDefault(p => p.ChildNodes.OfType<XmlElement>()
                               .Any(c => c.LocalName == name && Profile.IsXzepNamespace(c.NamespaceURI)))
                           ?? throw new VerificationException("2c",
                               $"ds:SignatureProperties musí obsahovať dva elementy ds:SignatureProperty pre xzep:SignatureVersion a xzep:ProductInfos – chýba xzep:{name}.");

            var target = property.GetAttribute("Target");
            if (target != "#" + ctx.Id)
                throw new VerificationException("2c",
                    $"ds:SignatureProperty pre xzep:{name} musí mať atribút Target nastavený na ds:Signature (#{ctx.Id}), nájdené '{target}'.");
        }
    }

    private static void CheckTransforms(SignatureContext ctx, XmlElement reference, string rule)
    {
        foreach (var transform in reference.SelectNodes("ds:Transforms/ds:Transform", ctx.Ns)!.Cast<XmlElement>())
        {
            var algorithm = transform.GetAttribute("Algorithm");
            if (!Profile.TransformMethods.Contains(algorithm))
                throw new VerificationException(rule,
                    $"Referencia '{Describe(reference)}': ds:Transform obsahuje algoritmus '{algorithm}', ktorý nie je podporovaný profilom XAdES_ZEPbp.");
        }
    }

    private static HashAlgorithmName CheckDigestMethod(SignatureContext ctx, XmlElement reference, string rule)
    {
        var algorithm = Attr(reference.SelectSingleNode("ds:DigestMethod", ctx.Ns), "Algorithm");
        if (algorithm == null)
            throw new VerificationException(rule, $"Referencia '{Describe(reference)}' neobsahuje ds:DigestMethod.");
        if (!Profile.DigestMethods.TryGetValue(algorithm, out var hash))
            throw new VerificationException(rule,
                $"Referencia '{Describe(reference)}': ds:DigestMethod obsahuje algoritmus '{algorithm}', ktorý nie je podporovaný profilom XAdES_ZEPbp.");
        return hash;
    }

    // ------------------------------------------------------------------------------------------
    // 3. Overenie platnosti podpisového certifikátu
    // ------------------------------------------------------------------------------------------

    /// <summary>3a – platnosť podpisového certifikátu voči času T z časovej pečiatky a voči poslednému CRL.</summary>
    private async Task<Rfc3161TimestampToken> VerifySigningCertificateAsync(SignatureContext ctx, X509Certificate2 certificate)
    {
        var token = ReadTimestamp(ctx, "3a");
        var time = token.TokenInfo.Timestamp.UtcDateTime;

        var notBefore = certificate.NotBefore.ToUniversalTime();
        var notAfter = certificate.NotAfter.ToUniversalTime();
        if (time < notBefore || time > notAfter)
            throw new VerificationException("3a",
                $"Podpisový certifikát nebol platný v čase T z časovej pečiatky ({Format(time)}); " +
                $"certifikát je platný od {Format(notBefore)} do {Format(notAfter)}.");

        var crl = await GetCrlAsync(certificate, "3a", "podpisový certifikát");
        var revoked = crl.GetRevocationDate(certificate);
        if (revoked.HasValue && revoked.Value <= time)
            throw new VerificationException("3a",
                $"Podpisový certifikát bol zrušený {Format(revoked.Value)} (pred časom T {Format(time)}) – nachádza sa v CRL {crl.Source}.");

        ctx.Log.Add($"3a OK – podpisový certifikát platný v čase T {Format(time)}, nie je zrušený (CRL {crl.Source})");
        return token;
    }

    // ------------------------------------------------------------------------------------------
    // 4. Overenie časovej pečiatky
    // ------------------------------------------------------------------------------------------

    private async Task VerifyTimestampAsync(SignatureContext ctx, Rfc3161TimestampToken token)
    {
        // 4a – podpisový certifikát časovej pečiatky voči UtcNow a poslednému CRL
        var tsaCertificate = FindTimestampSignerCertificate(token)
                             ?? throw new VerificationException("4a",
                                 "Časová pečiatka neobsahuje podpisový certifikát TSA (certifikát podľa SignerID sa nenašiel).");

        var now = DateTime.UtcNow;
        var notBefore = tsaCertificate.NotBefore.ToUniversalTime();
        var notAfter = tsaCertificate.NotAfter.ToUniversalTime();
        if (now < notBefore || now > notAfter)
            throw new VerificationException("4a",
                $"Podpisový certifikát časovej pečiatky ({tsaCertificate.Subject}) nie je platný v aktuálnom čase {Format(now)}; " +
                $"platnosť od {Format(notBefore)} do {Format(notAfter)}.");

        var crl = await GetCrlAsync(tsaCertificate, "4a", "certifikát časovej pečiatky");
        var revoked = crl.GetRevocationDate(tsaCertificate);
        if (revoked.HasValue && revoked.Value <= now)
            throw new VerificationException("4a",
                $"Podpisový certifikát časovej pečiatky ({tsaCertificate.Subject}) bol zrušený {Format(revoked.Value)} – nachádza sa v CRL {crl.Source}.");

        ctx.Log.Add($"4a OK – certifikát TSA '{tsaCertificate.GetNameInfo(X509NameType.SimpleName, false)}' platný teraz, nie je zrušený (CRL {crl.Source})");

        // 4b – MessageImprint voči ds:SignatureValue
        var signatureValue = (XmlElement)ctx.Signature.SelectSingleNode("ds:SignatureValue", ctx.Ns)!;
        var hashOid = token.TokenInfo.HashAlgorithmId.Value ?? "";
        if (!Profile.HashOids.TryGetValue(hashOid, out var hashAlgorithm))
            throw new VerificationException("4b", $"MessageImprint časovej pečiatky používa nepodporovaný hašovací algoritmus (OID {hashOid}).");

        var timestampElement = ctx.Signature.SelectSingleNode(
            "ds:Object/xades:QualifyingProperties/xades:UnsignedProperties/xades:UnsignedSignatureProperties/xades:SignatureTimeStamp", ctx.Ns);
        var canonicalization = Attr(timestampElement?.SelectSingleNode("ds:CanonicalizationMethod", ctx.Ns), "Algorithm") ?? Profile.C14N;

        // Podľa XAdES sa pečiatka počíta z kanonikalizovaného elementu ds:SignatureValue;
        // pre staršie pečiatky akceptujeme aj odtlačok samotnej (dekódovanej) hodnoty podpisu.
        var candidates = new List<Func<byte[]>>
        {
            () => XmlCanonicalizer.CanonicalizeElement(signatureValue, canonicalization, NamespaceScope.Document),
            () => XmlCanonicalizer.CanonicalizeElement(signatureValue, canonicalization, NamespaceScope.Signature),
            () => Convert.FromBase64String(signatureValue.InnerText)
        };

        var imprint = token.TokenInfo.GetMessageHash().ToArray();
        if (!candidates.Any(c => Matches(c, hashAlgorithm, imprint)))
            throw new VerificationException("4b",
                "MessageImprint z časovej pečiatky nesúhlasí s odtlačkom podpisu ds:SignatureValue – pečiatka nepatrí k tomuto podpisu.");

        ctx.Log.Add($"4b OK – MessageImprint ({hashAlgorithm.Name}) zodpovedá ds:SignatureValue");
    }

    private static Rfc3161TimestampToken ReadTimestamp(SignatureContext ctx, string rule)
    {
        var encapsulated = ctx.Signature.SelectSingleNode(
            "ds:Object/xades:QualifyingProperties/xades:UnsignedProperties/xades:UnsignedSignatureProperties/xades:SignatureTimeStamp/xades:EncapsulatedTimeStamp",
            ctx.Ns);
        if (encapsulated == null || string.IsNullOrWhiteSpace(encapsulated.InnerText))
            throw new VerificationException(rule,
                "Podpis neobsahuje časovú pečiatku (xades:SignatureTimeStamp/xades:EncapsulatedTimeStamp) – nie je možné určiť čas T.");

        byte[] data;
        try
        {
            data = Convert.FromBase64String(encapsulated.InnerText);
        }
        catch (FormatException)
        {
            throw new VerificationException(rule, "xades:EncapsulatedTimeStamp neobsahuje platné base64 dáta.");
        }

        // EncapsulatedTimeStamp je TimeStampToken; pre istotu zvládneme aj celú TimeStampResp (status + token)
        if (Rfc3161TimestampToken.TryDecode(data, out var token, out _))
            return token;
        try
        {
            var response = new AsnReader(data, AsnEncodingRules.BER).ReadSequence();
            response.ReadSequence(); // PKIStatusInfo
            if (response.HasData && Rfc3161TimestampToken.TryDecode(response.ReadEncodedValue(), out token, out _))
                return token;
        }
        catch (AsnContentException)
        {
        }

        throw new VerificationException(rule, "Časovú pečiatku (xades:EncapsulatedTimeStamp) sa nepodarilo dekódovať.");
    }

    /// <summary>Podpisový certifikát časovej pečiatky – certifikát z tokenu, ktorého issuer a sériové číslo zodpovedá SignerID.</summary>
    private static X509Certificate2? FindTimestampSignerCertificate(Rfc3161TimestampToken token)
    {
        var cms = token.AsSignedCms();
        if (cms.SignerInfos.Count == 0) return null;
        var signer = cms.SignerInfos[0];
        if (signer.Certificate != null) return signer.Certificate;

        if (signer.SignerIdentifier.Value is System.Security.Cryptography.Xml.X509IssuerSerial issuerSerial)
        {
            return cms.Certificates.Cast<X509Certificate2>().FirstOrDefault(c =>
                DistinguishedName.Matches(issuerSerial.IssuerName, c.IssuerName) &&
                string.Equals(c.SerialNumber.TrimStart('0'), issuerSerial.SerialNumber.TrimStart('0'), StringComparison.OrdinalIgnoreCase));
        }
        return null;
    }

    private async Task<Crl> GetCrlAsync(X509Certificate2 certificate, string rule, string description)
    {
        try
        {
            return await crlService.GetCrlAsync(certificate);
        }
        catch (CrlUnavailableException e)
        {
            throw new VerificationException(rule,
                $"Nepodarilo sa získať platný posledný CRL pre {description} ({certificate.Subject}): {e.Message}");
        }
    }

    // ------------------------------------------------------------------------------------------
    // 5. Core validation
    // ------------------------------------------------------------------------------------------

    /// <summary>5a – dereferencovanie URI, kanonikalizácia a overenie ds:DigestValue.</summary>
    private static void VerifyReferenceDigests(SignatureContext ctx, List<XmlElement> references)
    {
        foreach (var reference in references)
        {
            var uri = reference.GetAttribute("URI");
            var hashAlgorithm = CheckDigestMethod(ctx, reference, "5a");
            var transforms = reference.SelectNodes("ds:Transforms/ds:Transform", ctx.Ns)!
                .Cast<XmlElement>().Select(t => t.GetAttribute("Algorithm")).ToList();

            byte[] expected;
            try
            {
                expected = Convert.FromBase64String(reference.SelectSingleNode("ds:DigestValue", ctx.Ns)?.InnerText ?? "");
            }
            catch (FormatException)
            {
                throw new VerificationException("5a", $"Referencia '{Describe(reference)}': ds:DigestValue nie je platná base64 hodnota.");
            }

            var candidates = new List<Func<byte[]>>();
            if (uri.StartsWith('#'))
            {
                var target = FindById(ctx.Signature.OwnerDocument, uri[1..])
                             ?? throw new VerificationException("5a",
                                 $"Referencia '{Describe(reference)}': URI '{uri}' sa nepodarilo dereferencovať (element s Id neexistuje).");

                // Odkaz v rámci dokumentu je vždy node-set, ktorý sa prevedie na bajty pomocou C14N
                var first = transforms.Count > 0 ? transforms[0] : Profile.C14N;
                foreach (var scope in new[] { NamespaceScope.Document, NamespaceScope.Signature })
                    candidates.Add(() => ApplyRemaining(XmlCanonicalizer.CanonicalizeElement(target, first, scope), transforms));
            }
            else
            {
                var file = ctx.Container.ResolveFile(uri)
                           ?? throw new VerificationException("5a",
                               $"Referencia '{Describe(reference)}': URI '{uri}' sa nepodarilo dereferencovať (súbor v kontajneri neexistuje).");
                var content = ctx.Container.Files[file];

                // kanonikalizácia iba ak je uvedená v referencii
                if (transforms.Count == 0)
                    candidates.Add(() => content);
                else
                    candidates.Add(() =>
                    {
                        try
                        {
                            return ApplyRemaining(XmlCanonicalizer.CanonicalizeDocument(content, transforms[0]), transforms);
                        }
                        catch (XmlException e)
                        {
                            throw new VerificationException("5a",
                                $"Referencia '{Describe(reference)}': dokument '{file}' nie je XML, nie je ho možné kanonikalizovať ({e.Message}).");
                        }
                    });
            }

            if (!candidates.Any(c => Matches(c, hashAlgorithm, expected)))
                throw new VerificationException("5a",
                    $"Hodnota ds:DigestValue referencie '{Describe(reference)}' (URI '{uri}') nesúhlasí s vypočítaným odtlačkom – referencované dáta boli zmenené.");
        }

        ctx.Log.Add($"5a OK – odtlačky ds:DigestValue všetkých {references.Count} referencií sú správne");
    }

    /// <summary>5b – kanonikalizácia ds:SignedInfo a overenie ds:SignatureValue certifikátom z ds:KeyInfo.</summary>
    private static void VerifySignatureValue(SignatureContext ctx, XmlElement signedInfo, X509Certificate2 certificate)
    {
        var canonicalization = Attr(signedInfo.SelectSingleNode("ds:CanonicalizationMethod", ctx.Ns), "Algorithm")!;
        var signatureMethod = Attr(signedInfo.SelectSingleNode("ds:SignatureMethod", ctx.Ns), "Algorithm")!;
        var hashAlgorithm = Profile.SignatureMethods[signatureMethod];

        using var rsa = certificate.GetRSAPublicKey()
                        ?? throw new VerificationException("5b", "Podpisový certifikát v ds:KeyInfo neobsahuje RSA verejný kľúč.");

        byte[] signatureBytes;
        try
        {
            signatureBytes = Convert.FromBase64String(ctx.Signature.SelectSingleNode("ds:SignatureValue", ctx.Ns)!.InnerText);
        }
        catch (FormatException)
        {
            throw new VerificationException("5b", "ds:SignatureValue nie je platná base64 hodnota.");
        }

        var valid = new[] { NamespaceScope.Document, NamespaceScope.Signature }.Any(scope =>
        {
            var data = XmlCanonicalizer.CanonicalizeElement(signedInfo, canonicalization, scope);
            try
            {
                return rsa.VerifyData(data, signatureBytes, hashAlgorithm, RSASignaturePadding.Pkcs1);
            }
            catch (CryptographicException)
            {
                return false;
            }
        });

        if (!valid)
            throw new VerificationException("5b",
                "Hodnota podpisu ds:SignatureValue nie je platná – nezodpovedá kanonikalizovanému ds:SignedInfo a verejnému kľúču certifikátu v ds:KeyInfo.");

        ctx.Log.Add("5b OK – ds:SignatureValue overená verejným kľúčom z ds:KeyInfo");
    }

    // ------------------------------------------------------------------------------------------
    // Pomocné metódy
    // ------------------------------------------------------------------------------------------

    private static byte[] ApplyRemaining(byte[] data, List<string> transforms)
    {
        // Ďalšie transformácie (ak ich je viac) dostávajú na vstupe oktety -> znovu ako XML dokument
        for (var i = 1; i < transforms.Count; i++)
            data = XmlCanonicalizer.CanonicalizeDocument(data, transforms[i]);
        return data;
    }

    private static bool Matches(Func<byte[]> data, HashAlgorithmName algorithm, byte[] expected)
    {
        try
        {
            return Profile.Hash(algorithm, data()).AsSpan().SequenceEqual(expected);
        }
        catch (Exception e) when (e is FormatException or NotSupportedException or CryptographicException)
        {
            return false;
        }
    }

    private static XmlElement? FindById(XmlDocument document, string id)
    {
        foreach (XmlNode node in document.SelectNodes("//*[@Id]")!)
        {
            if (node is XmlElement element && element.GetAttribute("Id") == id)
                return element;
        }
        return null;
    }

    private static XmlNamespaceManager CreateNamespaceManager(XmlDocument document)
    {
        var ns = new XmlNamespaceManager(document.NameTable);
        ns.AddNamespace("ds", Profile.DsNs);
        ns.AddNamespace("xades", Profile.XadesNs);
        ns.AddNamespace("asic", Profile.AsicNs);
        return ns;
    }

    private static string? Attr(XmlNode? node, string name) =>
        node is XmlElement element && element.HasAttribute(name) ? element.GetAttribute(name) : null;

    private static string Describe(XmlElement reference)
    {
        var id = reference.GetAttribute("Id");
        return string.IsNullOrEmpty(id) ? reference.GetAttribute("URI") : id;
    }

    private static string Format(DateTime utc) => utc.ToString("yyyy-MM-dd HH:mm:ss") + " UTC";
}
