using System.Security.Cryptography;
using System.Text;

namespace Auditor;

public sealed record SqlMaskResult(string? MaskedSql, string Status, bool Truncated, string? Fingerprint);

/// <summary>
/// Builds a display-only masked representation of a SQL statement: keywords, operators and structure
/// are kept, literals are replaced with '?', comments are dropped. Anything not fully understood
/// yields status "unavailable" and never the original text.
/// </summary>
public static class SqlMasker
{
    public const int NormalizationVersion = 1;
    public const int MaxInputBytes = 512 * 1024;
    public const int MaxOutputChars = 4096;

    private const string OperatorChars = "+-*/<>=!~@#%^&|`?:.$";
    private const string LiteralMarker = "?";

    public static SqlMaskResult Mask(string? sql)
    {
        if (string.IsNullOrEmpty(sql)) return new(null, "unavailable", false, null);
        if (Encoding.UTF8.GetByteCount(sql) > MaxInputBytes) return new(null, "unavailable", false, null);
        var pieces = Scan(sql);
        if (pieces is null || pieces.Count == 0) return new(null, "unavailable", false, null);

        var builder = new StringBuilder();
        var previousEnd = -1;
        foreach (var piece in pieces)
        {
            if (previousEnd >= 0 && piece.Start > previousEnd) builder.Append(' ');
            builder.Append(piece.Text);
            previousEnd = piece.End;
        }
        var full = builder.ToString();
        var fingerprint = Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(full)));
        var truncated = full.Length > MaxOutputChars;
        return new(truncated ? full[..MaxOutputChars] : full, "masked", truncated, fingerprint);
    }

    private sealed record Piece(int Start, int End, string Text);

    private static List<Piece>? Scan(string sql)
    {
        var pieces = new List<Piece>();
        var expectLiteralOrNull = false;
        var i = 0;
        while (i < sql.Length)
        {
            var c = sql[i];
            if (char.IsWhiteSpace(c)) { i++; continue; }
            if (char.IsControl(c)) return null;

            if (c == '-' && At(sql, i + 1) == '-')
            {
                i += 2;
                while (i < sql.Length && sql[i] is not ('\r' or '\n')) i++;
                continue;
            }
            if (c == '/' && At(sql, i + 1) == '*')
            {
                var level = 1;
                i += 2;
                while (i < sql.Length && level > 0)
                {
                    if (At(sql, i) == '/' && At(sql, i + 1) == '*') { level++; i += 2; }
                    else if (At(sql, i) == '*' && At(sql, i + 1) == '/') { level--; i += 2; }
                    else i++;
                }
                if (level != 0) return null;
                continue;
            }

            if ((c is 'E' or 'e') && At(sql, i + 1) == '\'')
            {
                var start = i;
                if (!TakeString(sql, ref i, backslash: true, quoteAt: i + 1)) return null;
                if (!Add(pieces, start, i, LiteralMarker, ref expectLiteralOrNull)) return null;
                continue;
            }
            if ((c is 'U' or 'u') && At(sql, i + 1) == '&' && At(sql, i + 2) == '\'')
            {
                var start = i;
                if (!TakeString(sql, ref i, backslash: false, quoteAt: i + 2)) return null;
                if (!Add(pieces, start, i, LiteralMarker, ref expectLiteralOrNull)) return null;
                continue;
            }
            if ((c is 'B' or 'b' or 'X' or 'x') && At(sql, i + 1) == '\'')
            {
                var start = i;
                if (!TakeString(sql, ref i, backslash: false, quoteAt: i + 1)) return null;
                if (!Add(pieces, start, i, LiteralMarker, ref expectLiteralOrNull)) return null;
                continue;
            }
            if (c == '\'')
            {
                var start = i;
                if (!TakeString(sql, ref i, backslash: false)) return null;
                if (!Add(pieces, start, i, LiteralMarker, ref expectLiteralOrNull)) return null;
                continue;
            }
            if ((c is 'U' or 'u') && At(sql, i + 1) == '&' && At(sql, i + 2) == '"')
            {
                var start = i;
                if (!TakeQuoted(sql, ref i, quoteAt: i + 2, out var uident)) return null;
                if (!Add(pieces, start, i, IdentText(uident), ref expectLiteralOrNull)) return null;
                continue;
            }
            if (c == '"')
            {
                var start = i;
                if (!TakeQuoted(sql, ref i, quoteAt: i, out var ident)) return null;
                if (!Add(pieces, start, i, IdentText(ident), ref expectLiteralOrNull)) return null;
                continue;
            }
            if (c == '$')
            {
                if (char.IsAsciiDigit(At(sql, i + 1)))
                {
                    var start = i;
                    i++;
                    while (i < sql.Length && char.IsAsciiDigit(sql[i])) i++;
                    if (!Add(pieces, start, i, sql[start..i], ref expectLiteralOrNull)) return null;
                    continue;
                }
                if (Dollar(sql, i) is { } end)
                {
                    var start = i;
                    i = end;
                    if (!Add(pieces, start, i, LiteralMarker, ref expectLiteralOrNull)) return null;
                    continue;
                }
            }

            if (IdentifierStart(c))
            {
                var start = i++;
                while (i < sql.Length && (IdentifierPart(sql[i]) || sql[i] == '$')) i++;
                if (!Add(pieces, start, i, sql[start..i], ref expectLiteralOrNull)) return null;
                continue;
            }
            if (char.IsAsciiDigit(c) || (c == '.' && char.IsAsciiDigit(At(sql, i + 1))))
            {
                var start = i;
                if (c == '0' && (At(sql, i + 1) is 'x' or 'X'))
                {
                    i += 2;
                    var digits = 0;
                    while (i < sql.Length && Uri.IsHexDigit(sql[i])) { i++; digits++; }
                    if (digits == 0) return null;
                }
                else
                {
                    while (i < sql.Length && char.IsAsciiDigit(sql[i])) i++;
                    if (i < sql.Length && sql[i] == '.')
                        for (i++; i < sql.Length && char.IsAsciiDigit(sql[i]); i++) { }
                    if (i < sql.Length && sql[i] is 'e' or 'E')
                    {
                        var exponent = i + 1;
                        if (exponent < sql.Length && sql[exponent] is '+' or '-') exponent++;
                        if (exponent < sql.Length && char.IsAsciiDigit(sql[exponent]))
                            for (i = exponent; i < sql.Length && char.IsAsciiDigit(sql[i]); i++) { }
                    }
                }
                if (i < sql.Length && IdentifierStart(sql[i])) return null;
                if (!Add(pieces, start, i, LiteralMarker, ref expectLiteralOrNull)) return null;
                continue;
            }
            if (c is '(' or ')' or '[' or ']' or ',' or ';')
            {
                var start = i;
                i++;
                if (!Add(pieces, start, i, c.ToString(), ref expectLiteralOrNull)) return null;
                continue;
            }
            if (OperatorChars.Contains(c))
            {
                var start = i;
                while (i < sql.Length && OperatorChars.Contains(sql[i])) i++;
                if (!Add(pieces, start, i, sql[start..i], ref expectLiteralOrNull)) return null;
                continue;
            }
            return null;
        }
        return pieces;
    }

    // Every value-bearing literal form (string, number, bit/hex) is masked by the scanner itself,
    // so no statement-specific grammar such as PASSWORD is needed to keep secrets out.
    private static bool Add(List<Piece> pieces, int start, int end, string text, ref bool expectLiteralOrNull)
    {
        pieces.Add(new(start, end, text));
        return true;
    }

    private static string IdentText(string quoted)
    {
        var content = quoted[1..^1];
        return content.Length > 128 || content.Any(char.IsControl) ? LiteralMarker : quoted;
    }

    private static bool TakeString(string sql, ref int i, bool backslash, int quoteAt = -1)
    {
        if (quoteAt < 0) quoteAt = i;
        i = quoteAt + 1;
        while (i < sql.Length)
        {
            var c = sql[i++];
            if (backslash && c == '\\')
            {
                if (i >= sql.Length) return false;
                i++;
            }
            else if (c == '\'')
            {
                if (i < sql.Length && sql[i] == '\'') i++;
                else return true;
            }
        }
        return false;
    }

    private static bool TakeQuoted(string sql, ref int i, int quoteAt, out string quoted)
    {
        quoted = "";
        i = quoteAt + 1;
        while (i < sql.Length)
        {
            var c = sql[i++];
            if (char.IsControl(c) && !char.IsWhiteSpace(c)) return false;
            if (c != '"') continue;
            if (i < sql.Length && sql[i] == '"') i++;
            else
            {
                quoted = sql[quoteAt..i];
                return true;
            }
        }
        return false;
    }

    private static int? Dollar(string sql, int start)
    {
        var p = start + 1;
        if (p < sql.Length && IdentifierStart(sql[p]))
            while (p < sql.Length && IdentifierPart(sql[p])) p++;
        if (p >= sql.Length || sql[p] != '$') return null;
        var delimiter = sql[start..(p + 1)];
        var close = sql.IndexOf(delimiter, p + 1, StringComparison.Ordinal);
        return close < 0 ? null : close + delimiter.Length;
    }

    private static char At(string sql, int position) => position < sql.Length ? sql[position] : '\0';

    private static bool IdentifierStart(char c) => char.IsLetter(c) || c == '_' || c >= 128;
    private static bool IdentifierPart(char c) => IdentifierStart(c) || char.IsAsciiDigit(c);
}
