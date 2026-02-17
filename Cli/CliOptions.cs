namespace DNSTTRelayScanner.Cli;

internal sealed class CliOptions
{
    public string InputFile { get; init; } = string.Empty;
    public int Threads { get; init; } = 4;
    public string Domain { get; init; } = "google.com";
    public string RecordType { get; init; } = "TXT";
    public bool UseRandomSubdomain { get; init; }

    public static bool TryParse(string[] args, out CliOptions options)
    {
        string? file = null;
        int threads = 4;
        string domain = "google.com";
        string recordType = "TXT";
        bool random = false;

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "-f":
                case "--file":
                    if (++i >= args.Length) return Fail(out options);
                    file = args[i];
                    break;

                case "-p":
                    if (++i >= args.Length || !int.TryParse(args[i], out threads))
                        return Fail(out options);
                    break;

                case "-d":
                    if (++i >= args.Length) return Fail(out options);
                    domain = args[i];
                    break;

                //case "-t":
                //    if (++i >= args.Length) return Fail(out options);
                //    recordType = args[i];
                //    break;

                case "-r":
                    random = true;
                    break;

                default:
                    return Fail(out options);
            }
        }

        if (string.IsNullOrWhiteSpace(file))
            return Fail(out options);

        options = new CliOptions
        {
            InputFile = file,
            Threads = threads,
            Domain = domain,
            RecordType = recordType,
            UseRandomSubdomain = random
        };

        return true;
    }

    public static void ShowHelp()
    {
        Console.WriteLine("Usage:");
        Console.WriteLine("  dotnet run -- -f <file> [options]");
        Console.WriteLine();
        Console.WriteLine("Options:");
        Console.WriteLine("  -p <n>     Threads (default 4)");
        //Console.WriteLine("  -t <type>  DNS record type");
        Console.WriteLine("  -d <dom>   Domain (default google.com)");
        Console.WriteLine("  -r         Enable random subdomain");
    }

    private static bool Fail(out CliOptions options)
    {
        options = default!;
        return false;
    }
}