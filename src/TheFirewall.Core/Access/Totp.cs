using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace TheFirewall.Core.Access;

/// <summary>Time-based one-time passwords (RFC 6238, HMAC-SHA1, 30 seconds, 6 digits) as used by authenticator apps.</summary>
public static class Totp
{
    public const int Digits = 6;
    public const int StepSeconds = 30;
    private const string Base32Alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    /// <summary>A new random 160-bit secret.</summary>
    public static byte[] NewSecret() => RandomNumberGenerator.GetBytes(20);

    public static long Counter(DateTimeOffset time) => time.ToUnixTimeSeconds() / StepSeconds;

    /// <summary>The code for a counter (HOTP, RFC 4226).</summary>
    public static string Code(byte[] secret, long counter, int digits = Digits)
    {
        Span<byte> message = stackalloc byte[8];
        for (int i = 7; i >= 0; i--)
        {
            message[i] = (byte)(counter & 0xFF);
            counter >>= 8;
        }

        Span<byte> hash = stackalloc byte[20];
        HMACSHA1.HashData(secret, message, hash);
        int offset = hash[^1] & 0x0F;
        int binary = ((hash[offset] & 0x7F) << 24) | (hash[offset + 1] << 16) | (hash[offset + 2] << 8) | hash[offset + 3];
        int modulo = (int)Math.Pow(10, digits);
        return (binary % modulo).ToString(CultureInfo.InvariantCulture).PadLeft(digits, '0');
    }

    /// <summary>
    /// The digits of a typed or pasted code as ASCII: "669 144", "669-144", codes with invisible characters
    /// (non-breaking or zero-width spaces) and digits of other scripts (e.g. full-width "６６９１４４") all count.
    /// </summary>
    public static string DigitsOf(string? code)
    {
        var digits = new StringBuilder(Digits);
        foreach (char c in code ?? string.Empty)
        {
            if (char.IsDigit(c) && char.GetNumericValue(c) is >= 0 and <= 9 and var value)
            {
                digits.Append((char)('0' + (int)value));
            }
        }

        return digits.ToString();
    }

    /// <summary>
    /// Checks a code against the current time step and the ones next to it (clocks drift a little). Returns the matching
    /// counter, or null. Codes at or before <paramref name="lastUsedCounter"/> are refused, so a code works only once.
    /// </summary>
    public static long? Verify(byte[] secret, string? code, DateTimeOffset now, long lastUsedCounter, int window = 1)
    {
        var digits = DigitsOf(code);
        if (digits.Length != Digits)
        {
            return null;
        }

        long current = Counter(now);
        long? match = null;
        for (long counter = current - window; counter <= current + window; counter++)
        {
            // Compare every candidate in constant time; no early exit.
            if (CryptographicOperations.FixedTimeEquals(Encoding.ASCII.GetBytes(Code(secret, counter)), Encoding.ASCII.GetBytes(digits)) && counter > lastUsedCounter)
            {
                match ??= counter;
            }
        }

        return match;
    }

    public static string ToBase32(byte[] data)
    {
        var result = new StringBuilder((data.Length * 8 + 4) / 5);
        int buffer = 0, bits = 0;
        foreach (var b in data)
        {
            buffer = (buffer << 8) | b;
            bits += 8;
            while (bits >= 5)
            {
                result.Append(Base32Alphabet[(buffer >> (bits - 5)) & 31]);
                bits -= 5;
            }
        }

        if (bits > 0)
        {
            result.Append(Base32Alphabet[(buffer << (5 - bits)) & 31]);
        }

        return result.ToString();
    }

    public static byte[] FromBase32(string text)
    {
        var clean = text.Trim().TrimEnd('=').Replace(" ", string.Empty, StringComparison.Ordinal).ToUpperInvariant();
        var bytes = new List<byte>(clean.Length * 5 / 8);
        int buffer = 0, bits = 0;
        foreach (var c in clean)
        {
            int value = Base32Alphabet.IndexOf(c, StringComparison.Ordinal);
            if (value < 0)
            {
                throw new FormatException("The secret is not valid Base32.");
            }

            buffer = (buffer << 5) | value;
            bits += 5;
            if (bits >= 8)
            {
                bytes.Add((byte)((buffer >> (bits - 8)) & 0xFF));
                bits -= 8;
            }
        }

        return [.. bytes];
    }

    /// <summary>The link authenticator apps read from a QR code.</summary>
    public static string OtpAuthUri(string issuer, string account, string base32Secret) =>
        $"otpauth://totp/{Uri.EscapeDataString(issuer)}:{Uri.EscapeDataString(account)}?secret={base32Secret}&issuer={Uri.EscapeDataString(issuer)}&algorithm=SHA1&digits={Digits}&period={StepSeconds}";
}
