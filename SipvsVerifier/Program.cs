using System.Text;
using SipvsVerifier;

// Overenie XAdES-T podpisov (Cvičenie 5)
//   dotnet run                         – interaktívny režim (výber vzorky po jednej alebo všetky naraz)
//   dotnet run -- vzorky               – overí všetky vzorky v priečinku
//   dotnet run -- vzorky/01.asice      – overí jednu vzorku (vypíše aj úspešné kroky)
//   dotnet run -- vzorky -v            – pri hromadnom overení vypíše aj úspešné kroky

Console.OutputEncoding = Encoding.UTF8;

string[] extensions = [".asice", ".asics", ".sce", ".scs", ".zip", ".xml"];
var crlDirectories = new[] { Directory.GetCurrentDirectory(), AppContext.BaseDirectory, FindProjectDirectory() }
    .Where(d => d != null)
    .Select(d => Path.Combine(d!, "crl"))
    .ToArray();
var verifier = new SignatureVerifier(new CrlService(crlDirectories));

var verbose = args.Any(a => a is "-v" or "--detail");
var paths = args.Where(a => !a.StartsWith('-')).ToList();

if (paths.Count > 0)
{
    var files = paths.SelectMany(ExpandPath).ToList();
    if (files.Count == 0)
    {
        Console.WriteLine("Nenašli sa žiadne vzorky na overenie.");
        return 1;
    }
    await VerifyAndPrintAsync(files, verbose || files.Count == 1);
    return 0;
}

// Interaktívny režim
var folder = FindDefaultFolder();
while (true)
{
    var samples = Directory.Exists(folder) ? ExpandPath(folder).ToList() : new List<string>();

    Console.WriteLine();
    Console.WriteLine($"Vzorky v priečinku '{folder}':");
    for (var i = 0; i < samples.Count; i++)
        Console.WriteLine($"  {i + 1,2}. {Path.GetFileName(samples[i])}");
    if (samples.Count == 0)
        Console.WriteLine("  (žiadne)");
    Console.WriteLine();
    Console.Write("Zadaj číslo vzorky, 'a' = všetky, cestu k súboru/priečinku, 'q' = koniec: ");

    var input = Console.ReadLine()?.Trim().Trim('"');
    if (input == null || input.Equals("q", StringComparison.OrdinalIgnoreCase))
        return 0;
    if (input.Length == 0)
        continue;

    Console.WriteLine();
    if (input.Equals("a", StringComparison.OrdinalIgnoreCase))
        await VerifyAndPrintAsync(samples, verbose);
    else if (int.TryParse(input, out var number) && number >= 1 && number <= samples.Count)
        await VerifyAndPrintAsync(new[] { samples[number - 1] }, true);
    else if (Directory.Exists(input))
        folder = input;
    else if (File.Exists(input))
        await VerifyAndPrintAsync(new[] { input }, true);
    else
        Console.WriteLine("Neplatná voľba.");
}

async Task VerifyAndPrintAsync(IReadOnlyList<string> files, bool detail)
{
    var valid = 0;
    foreach (var file in files)
    {
        var result = await verifier.VerifyFileAsync(file);
        Print(result, detail);
        if (result.IsValid) valid++;
    }

    if (files.Count > 1)
    {
        Console.WriteLine(new string('-', 72));
        Console.WriteLine($"Spolu: {files.Count}, platné: {valid}, neplatné: {files.Count - valid}");
    }
}

void Print(VerificationResult result, bool detail)
{
    var original = Console.ForegroundColor;
    Console.ForegroundColor = result.IsValid ? ConsoleColor.Green : ConsoleColor.Red;
    Console.Write(result.IsValid ? "[ PLATNÝ  ] " : "[NEPLATNÝ ] ");
    Console.ForegroundColor = original;
    Console.WriteLine(result.FileName);

    if (detail)
    {
        foreach (var check in result.PassedChecks)
            Console.WriteLine("    " + check);
    }

    if (result.Rule != null)
    {
        var ruleText = Profile.RuleTexts.TryGetValue(result.Rule, out var text) ? text : "";
        Console.WriteLine($"    Pravidlo {result.Rule}: {ruleText}");
        Console.WriteLine($"    Chyba: {result.Message}");
    }
    else
    {
        Console.WriteLine($"    {result.Message}");
    }
    Console.WriteLine();
}

IEnumerable<string> ExpandPath(string path)
{
    if (Directory.Exists(path))
    {
        return Directory.EnumerateFiles(path)
            .Where(f => extensions.Contains(Path.GetExtension(f).ToLowerInvariant()))
            .OrderBy(f => f, StringComparer.OrdinalIgnoreCase);
    }
    if (File.Exists(path))
        return new[] { path };

    Console.WriteLine($"Cesta '{path}' neexistuje.");
    return Array.Empty<string>();
}

string FindDefaultFolder()
{
    var candidates = new[] { Directory.GetCurrentDirectory(), FindProjectDirectory(), AppContext.BaseDirectory };
    foreach (var directory in candidates)
    {
        if (directory == null) continue;
        var folderPath = Path.Combine(directory, "vzorky");
        if (Directory.Exists(folderPath)) return folderPath;
    }
    return "vzorky";
}

// Priečinok s SipvsVerifier.csproj (pri spustení z bin/Debug/net8.0)
string? FindProjectDirectory()
{
    for (var directory = new DirectoryInfo(AppContext.BaseDirectory); directory != null; directory = directory.Parent)
    {
        if (File.Exists(Path.Combine(directory.FullName, "SipvsVerifier.csproj")))
            return directory.FullName;
    }
    return null;
}
