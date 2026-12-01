# SipvsVerifier – Cvičenie 5: overenie XAdES-T podpisu

Konzolová aplikácia, ktorá overí podpisy XAdES-T (profil XAdES_ZEPbp) v ASiC-E kontajneroch (`.asice`).
Kroky overenia idú v tomto poradí podľa `OvereniePodpisu.doc`: **1a → 1b → 2a → 2b → 2c → 3a → 4a → 4b → 5a → 5b**.
Pri prvej chybe aplikácia vypíše číslo pravidla a konkrétnu chybu a **ďalšie kontroly už nerobí**.

## Spustenie

```bash
cd SipvsVerifier
dotnet run                              # interaktívne: číslo vzorky = jedna, 'a' = všetky naraz
dotnet run -- vzorky                    # všetky vzorky v priečinku
dotnet run -- vzorky/00_platny_xades_t.asice   # jedna vzorka (vypíše aj úspešné kroky)
dotnet run -- vzorky -v                 # všetky + úspešné kroky pri každej vzorke
```

Vzorky od cvičiaceho stačí nakopírovať do priečinka `vzorky/`.

Príklad výstupu:

```
[NEPLATNÝ ] 06_2b_DigestMethod_sha1.asice
    [2b] Referencia 'Reference_06b0…': ds:DigestMethod obsahuje algoritmus 'http://www.w3.org/2000/09/xmldsig#sha1', ktorý nie je podporovaný profilom XAdES_ZEPbp.
```

## Čo sa kontroluje

| Krok | Kontrola | Kde v kóde |
|---|---|---|
| 1a | `xzep:SignatureVersion` z namespace `http://www.ditec.sk/ep/signature_formats/xades_zepbp/v1.0`, `ds:Signature` má atribút `xmlns:ds` | `VerifyDocumentProfile` |
| 1b | `XAdESSignatures` má `xmlns:asic="http://uri.etsi.org/02918/v1.2.1#"` | `VerifyDocumentProfile` |
| 2a | `ds:SignatureMethod` ∈ rsa-sha256/384/512, `ds:CanonicalizationMethod` ∈ c14n, c14n11, exc-c14n | `VerifyAlgorithms` |
| 2b | `ds:Transform` (iba c14n algoritmy) a `ds:DigestMethod` (sha256/384/512) vo všetkých referenciách | `VerifyReferenceAlgorithms` |
| 2c | Id na `ds:Signature` a `ds:SignatureValue`; referencie na KeyInfo / SignatureProperties / SignedProperties so správnym `Type`; ostatné referencie bez `Type`; obsah `ds:KeyInfo` (X509Certificate, IssuerSerial, SubjectName sa zhodujú s certifikátom); `ds:SignatureProperties` (SignatureVersion + ProductInfos, `Target`); referencie na súbory v kontajneri + MIME type v `DataObjectFormat` | `VerifyProfileElements` |
| 3a | podpisový certifikát platný v čase T z časovej pečiatky a nie je zrušený pred T v poslednom CRL | `VerifySigningCertificateAsync` |
| 4a | certifikát TSA (podľa SignerID z tokenu) platný teraz (UtcNow) a nie je v poslednom CRL | `VerifyTimestampAsync` |
| 4b | MessageImprint z pečiatky = odtlačok kanonikalizovaného `ds:SignatureValue` | `VerifyTimestampAsync` |
| 5a | dereferencovanie URI (`#Id` v podpise alebo súbor v kontajneri), kanonikalizácia (iba ak je v referencii), porovnanie `ds:DigestValue` | `VerifyReferenceDigests` |
| 5b | kanonikalizácia `ds:SignedInfo` a overenie `ds:SignatureValue` verejným kľúčom z `ds:KeyInfo` (posledný krok) | `VerifySignatureValue` |

### Poznámky k implementácii

- **Kanonikalizácia podstromu** (`XmlCanonicalizer`): pri inkluzívnej C14N sa na koreň podstromu dopĺňajú menné priestory predkov,
  teda aj `xmlns:asic` z obálky. Ak odtlačok/podpis nesedí, skúsi sa ešte variant s mennými priestormi iba po `ds:Signature`
  (podpis vypočítaný pred vložením do ASiC obálky). Rovnaký princíp „old/new“ používa aj príklad v `OvereniePodpisu.doc`.
- **CRL** sa sťahuje z distribučného bodu (rozšírenie *CRL Distribution Points*) v certifikáte. Ak nie je dostupný
  (offline), aplikácia použije najnovší `*.crl` súbor od toho istého vydavateľa z priečinka `crl/`.
- XML sa načítava cez `XmlReader.Create`, ktorý normalizuje CRLF → LF. Inak by odtlačky D.Signer podpisov nesedeli.
- C14N 1.1 .NET neimplementuje, preto sa pre ňu použije C14N 1.0. Pre bežné dokumenty je výsledok rovnaký.

## Testovacie vzorky (`vzorky/`)

Vygenerované z vlastného podpísaného `purchase-order-xades-t.asice`. Každá vzorka je pokazená tak, aby padla na danom pravidle:

| Vzorka | Očakávaný výsledok |
|---|---|
| 00_platny_xades_t | platný (ak je dostupné CRL) |
| 01_1a_zly_namespace_SignatureVersion | 1a |
| 02_1a_Signature_bez_xmlns_ds | 1a |
| 03_1b_zly_xmlns_asic | 1b |
| 04_2a_SignatureMethod_rsa-sha1 | 2a |
| 05_2a_CanonicalizationMethod_WithComments | 2a |
| 06_2b_DigestMethod_sha1 | 2b |
| 07_2b_Transform_base64 | 2b |
| 08_2c_SignatureValue_bez_Id | 2c |
| 09_2c_KeyInfo_zly_Type | 2c |
| 10_2c_dokument_s_atributom_Type | 2c |
| 11_2c_X509SubjectName_nesuhlasi | 2c |
| 12_2c_X509SerialNumber_nesuhlasi | 2c |
| 13_2c_SignatureProperty_zly_Target | 2c |
| 14_2c_chyba_podpisany_subor | 2c |
| 15_2c_chyba_MimeType | 2c |
| 16_3a_bez_casovej_peciatky | 3a (XAdES-BES nemá čas T) |
| 17_4b_zmenena_SignatureValue | 4b |
| 18_5a_zmeneny_xml_dokument | 5a |
| 19_5a_zmenene_SigningTime | 5a |
| 20_5b_prepocitany_odtlacok_bez_podpisu | 5b |

Vzorky 17–20 potrebujú pri krokoch 3a a 4a stiahnuť CRL, takže vyžadujú internet alebo CRL v priečinku `crl/`.
