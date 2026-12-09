using Auditor;

public sealed class SqlMaskerTests
{
    private static SqlMaskResult Mask(string sql) => SqlMasker.Mask(sql);

    private static void NoSecrets(SqlMaskResult result, params string[] secrets)
    {
        Assert.NotNull(result.MaskedSql);
        foreach (var secret in secrets)
        {
            Assert.DoesNotContain(secret, result.MaskedSql, StringComparison.Ordinal);
            if (result.Fingerprint is { } fingerprint) Assert.DoesNotContain(secret, fingerprint, StringComparison.Ordinal);
        }
    }

    [Fact]
    public void SpecExampleMasksStringLiterals()
    {
        var result = Mask("UPDATE users SET password = 'secret' WHERE email = 'a@b.com'");
        Assert.Equal("masked", result.Status);
        Assert.Equal("UPDATE users SET password = ? WHERE email = ?", result.MaskedSql);
        Assert.False(result.Truncated);
        Assert.Matches("^[0-9a-f]{64}$", result.Fingerprint!);
        NoSecrets(result, "secret", "a@b.com");
    }

    [Fact]
    public void EscapedQuotesAndEPrefixesAreMasked()
    {
        var result = Mask("SELECT 'it''s', E'c:\\\\path \\'quoted\\''");
        Assert.Equal("SELECT ?, ?", result.MaskedSql);
        NoSecrets(result, "path", "quoted");
    }

    [Fact]
    public void DollarQuotedAndUnicodeStringsAreMasked()
    {
        var result = Mask("SELECT $$dollar 'secret' body$$, $tag$other body$tag$, U&'d\\0061tа'");
        Assert.Equal("SELECT ?, ?, ?", result.MaskedSql);
        NoSecrets(result, "secret", "other body");
    }

    [Fact]
    public void NumericHexAndBitLiteralsAreMasked()
    {
        var result = Mask("INSERT INTO t VALUES (1, 2.5, .75, 1e-3, 0x1A2B, B'0101', X'FF', $1)");
        Assert.Equal("INSERT INTO t VALUES (?, ?, ?, ?, ?, ?, ?, $1)", result.MaskedSql);
        NoSecrets(result, "1A2B", "0101");
    }

    [Fact]
    public void CommentsAreRemovedIncludingNested()
    {
        var result = Mask("SELECT 1 /* outer /* inner secret */ more */ -- line secret\nFROM t");
        Assert.Equal("SELECT ? FROM t", result.MaskedSql);
        NoSecrets(result, "secret", "more");
    }

    [Fact]
    public void MultipleStatementsAreMaskedTogether()
    {
        var result = Mask("UPDATE a SET x = 'one'; DELETE FROM b WHERE y = 'two'");
        Assert.Equal("UPDATE a SET x = ?; DELETE FROM b WHERE y = ?", result.MaskedSql);
        NoSecrets(result, "one", "two");
    }

    [Fact]
    public void RolePasswordLiteralIsMasked()
    {
        var masked = Mask("CREATE ROLE demo LOGIN PASSWORD 'supersecret123'");
        Assert.Equal("CREATE ROLE demo LOGIN PASSWORD ?", masked.MaskedSql);
        NoSecrets(masked, "supersecret123");
        Assert.Equal("ALTER ROLE demo PASSWORD NULL", Mask("ALTER ROLE demo PASSWORD NULL").MaskedSql);
        var numeric = Mask("CREATE ROLE demo PASSWORD 12345");
        Assert.Equal("CREATE ROLE demo PASSWORD ?", numeric.MaskedSql);
    }

    [Fact]
    public void BrokenInputNeverReturnsOriginal()
    {
        foreach (var broken in new[] { "SELECT 'unterminated", "SELECT /* unclosed", "SELECT 123abc" })
        {
            var result = Mask(broken);
            Assert.Equal("unavailable", result.Status);
            Assert.Null(result.MaskedSql);
            Assert.Null(result.Fingerprint);
        }
        Assert.Equal("unavailable", Mask(null).Status);
    }

    [Fact]
    public void OversizedInputIsRejectedWithoutMasking()
    {
        var huge = "SELECT " + new string('a', SqlMasker.MaxInputBytes);
        var result = Mask(huge);
        Assert.Equal("unavailable", result.Status);
        Assert.Null(result.MaskedSql);
    }

    [Fact]
    public void LongOutputIsTruncatedButFingerprintCoversFullText()
    {
        var sql = "SELECT " + string.Join(", ", Enumerable.Range(0, 1600).Select(n => $"'value-{n}'"));
        var result = Mask(sql);
        Assert.Equal("masked", result.Status);
        Assert.True(result.Truncated);
        Assert.Equal(SqlMasker.MaxOutputChars, result.MaskedSql!.Length);
        Assert.Equal(result.Fingerprint, Mask(sql).Fingerprint);
        Assert.DoesNotContain("value-1599", result.MaskedSql, StringComparison.Ordinal);
    }

    [Fact]
    public void IdentifiersAndStructureAreKept()
    {
        var result = Mask("UPDATE public.users AS u SET u.note = 'x' WHERE u.id IN (SELECT id FROM audit.tbl)");
        Assert.Equal("UPDATE public.users AS u SET u.note = ? WHERE u.id IN (SELECT id FROM audit.tbl)", result.MaskedSql);
        var quoted = Mask("SELECT \"weird column\" FROM \"tbl\"");
        Assert.Equal("SELECT \"weird column\" FROM \"tbl\"", quoted.MaskedSql);
        var longIdent = Mask("SELECT \"" + new string('x', 200) + "\"");
        Assert.Equal("SELECT ?", longIdent.MaskedSql);
    }

    [Fact]
    public void FingerprintsAreStableForEqualShapeAndDifferForDifferentShape()
    {
        // Two statements differing only in literal values legitimately share a fingerprint.
        var left = Mask("UPDATE t SET a = 'x'");
        var right = Mask("UPDATE t SET a = 'x'");
        var sameShape = Mask("UPDATE t SET a = 'y'");
        var other = Mask("DELETE FROM t");
        Assert.Equal(left.Fingerprint, right.Fingerprint);
        Assert.Equal(left.Fingerprint, sameShape.Fingerprint);
        Assert.NotEqual(left.Fingerprint, other.Fingerprint);
    }
}
