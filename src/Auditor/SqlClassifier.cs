namespace Auditor;

public enum SqlAction { OtherSupported, Drop, Truncate, RoleChange, PrivilegeChange, WideUpdate, WideDelete, FilteredUpdate, FilteredDelete }
public sealed record SqlClassification(IReadOnlySet<SqlAction> Actions, bool HasUnclassified);

public static class SqlClassifier
{
    private enum Kind { Word, Name, Literal, Symbol, Group }
    private sealed record Token(Kind Kind, string Value, List<Token>? Items = null)
    {
        public bool IsWord(string value) => Kind == Kind.Word && Value == value;
        public bool IsSymbol(string value) => Kind == Kind.Symbol && Value == value;
        public bool IsGroup(string value) => Kind == Kind.Group && Value == value;
        public bool IsName => Kind is Kind.Name or Kind.Word;
    }

    public static SqlClassification Classify(string sql)
    {
        var actions = new HashSet<SqlAction>();
        if (sql.Length > 512 * 1024 || Tokenize(sql) is not { } tokens) return new(actions, true);
        var unknown = false;
        var hasStatement = false;
        var start = 0;
        for (var i = 0; i <= tokens.Count; i++)
        {
            if (i < tokens.Count && !tokens[i].IsSymbol(";")) continue;
            if (i > start)
            {
                hasStatement = true;
                var classified = ClassifyStatement(tokens.GetRange(start, i - start), actions);
                unknown |= !classified;
            }
            start = i + 1;
        }
        return new(actions, unknown || !hasStatement);
    }

    private static bool ClassifyStatement(List<Token> tokens, HashSet<SqlAction> actions)
    {
        if (tokens.Count < 2 || tokens[0].Kind != Kind.Word || tokens.Exists(t => t.IsSymbol(";"))) return false;
        var command = 0;
        var allKnown = true;
        if (tokens[0].IsWord("WITH"))
        {
            var pos = tokens[1].IsWord("RECURSIVE") ? 2 : 1;
            while (true)
            {
                if (pos >= tokens.Count || !tokens[pos++].IsName) return false;
                if (pos < tokens.Count && tokens[pos].IsGroup("(")) pos++;
                if (!TakeWord("AS", ref pos)) return false;
                if (TakeWord("NOT", ref pos)) { if (!TakeWord("MATERIALIZED", ref pos)) return false; }
                else TakeWord("MATERIALIZED", ref pos);
                if (pos >= tokens.Count || !tokens[pos].IsGroup("(")) return false;
                allKnown &= ClassifyStatement(tokens[pos++].Items!, actions);
                if (pos >= tokens.Count) return false;
                if (!tokens[pos].IsSymbol(",")) break;
                pos++;
            }
            command = pos;
        }

        var first = tokens[command];
        var next = command + 1;
        if (first.Kind != Kind.Word || next >= tokens.Count) return false;
        var second = tokens[next];
        var role = second.Kind == Kind.Word && second.Value is "ROLE" or "USER" or "GROUP" &&
            !(second.IsWord("USER") && next + 1 < tokens.Count && tokens[next + 1].IsWord("MAPPING"));
        switch (first.Value)
        {
            case "DROP":
                actions.Add(SqlAction.Drop);
                if (role) actions.Add(SqlAction.RoleChange);
                return allKnown;
            case "TRUNCATE": actions.Add(SqlAction.Truncate); return allKnown;
            case "CREATE" or "ALTER" when role: actions.Add(SqlAction.RoleChange); return allKnown;
            case "GRANT" or "REVOKE": actions.Add(SqlAction.PrivilegeChange); return allKnown;
            case "ALTER" when second.IsWord("DEFAULT") && next + 1 < tokens.Count && tokens[next + 1].IsWord("PRIVILEGES"):
                if (!tokens.Skip(next + 2).Any(t => t.IsWord("GRANT") || t.IsWord("REVOKE"))) return false;
                actions.Add(SqlAction.PrivilegeChange);
                return allKnown;
            case "REASSIGN" when second.IsWord("OWNED"): actions.Add(SqlAction.PrivilegeChange); return allKnown;
            case "UPDATE": return ClassifyWrite(true) && allKnown;
            case "DELETE": return ClassifyWrite(false) && allKnown;
            case "SELECT" or "VALUES" or "INSERT" or "CREATE" or "ALTER":
                actions.Add(SqlAction.OtherSupported);
                return allKnown;
            default: return false;
        }

        bool TakeWord(string word, ref int pos)
        {
            if (pos >= tokens.Count || !tokens[pos].IsWord(word)) return false;
            pos++;
            return true;
        }

        bool ClassifyWrite(bool update)
        {
            var pos = next;
            if (!update && !TakeWord("FROM", ref pos)) return false;
            var only = TakeWord("ONLY", ref pos);
            if (only && pos < tokens.Count && tokens[pos].IsGroup("("))
            {
                var name = 0;
                var group = tokens[pos++].Items!;
                if (!TakeRelation(group, ref name) || name != group.Count) return false;
            }
            else if (!TakeRelation(tokens, ref pos)) return false;
            if (pos < tokens.Count && tokens[pos].IsSymbol("*")) pos++;
            bool IsClause(Token t) => t.IsWord("WHERE") || t.IsWord("RETURNING") || t.IsWord(update ? "SET" : "USING");
            if (TakeWord("AS", ref pos))
            {
                if (pos >= tokens.Count || !tokens[pos].IsName || IsClause(tokens[pos])) return false;
                pos++;
            }
            else if (pos < tokens.Count && tokens[pos].IsName && !IsClause(tokens[pos])) pos++;
            if (update)
            {
                if (!TakeWord("SET", ref pos) || pos >= tokens.Count || IsClause(tokens[pos])) return false;
            }
            else if (TakeWord("USING", ref pos))
            {
                if (pos >= tokens.Count || IsClause(tokens[pos])) return false;
            }
            else if (pos < tokens.Count && !IsClause(tokens[pos])) return false;

            for (var i = pos; i < tokens.Count; i++)
            {
                if (tokens[i].IsWord("RETURNING")) break;
                if (!tokens[i].IsWord("WHERE")) continue;
                if (i + 1 >= tokens.Count || IsClause(tokens[i + 1])) return false;
                actions.Add(update ? SqlAction.FilteredUpdate : SqlAction.FilteredDelete);
                return true;
            }
            actions.Add(update ? SqlAction.WideUpdate : SqlAction.WideDelete);
            return true;
        }
    }

    private static bool TakeRelation(List<Token> tokens, ref int pos)
    {
        if (pos >= tokens.Count || !tokens[pos++].IsName) return false;
        var parts = 1;
        while (pos < tokens.Count && tokens[pos].IsSymbol("."))
        {
            if (++parts > 3 || ++pos >= tokens.Count || !tokens[pos++].IsName) return false;
        }
        return true;
    }

    private static List<Token>? Tokenize(string sql)
    {
        var groups = new Stack<(char Close, List<Token> Items)>();
        var root = new List<Token>();
        groups.Push(('\0', root));
        for (var i = 0; i < sql.Length;)
        {
            var c = sql[i];
            if (char.IsWhiteSpace(c)) { i++; continue; }
            if (Pair(i, '-', '-'))
            {
                i += 2;
                while (i < sql.Length && sql[i] is not ('\r' or '\n')) i++;
                continue;
            }
            if (Pair(i, '/', '*'))
            {
                var level = 1;
                i += 2;
                while (i < sql.Length && level > 0)
                {
                    if (Pair(i, '/', '*')) { level++; i += 2; }
                    else if (Pair(i, '*', '/')) { level--; i += 2; }
                    else i++;
                }
                if (level != 0) return null;
                continue;
            }

            var output = groups.Peek().Items;
            if (c is '(' or '[')
            {
                if (groups.Count > 64) return null;
                var inner = new List<Token>();
                output.Add(new(Kind.Group, c.ToString(), inner));
                groups.Push((c == '(' ? ')' : ']', inner));
                i++;
            }
            else if (c is ')' or ']')
            {
                if (groups.Peek().Close != c) return null;
                groups.Pop();
                i++;
            }
            else if (c is '\'' or '"' || Pair(i, 'E', '\'') || Pair(i, 'e', '\''))
            {
                var escape = c is 'E' or 'e';
                if (escape) i++;
                var quote = sql[i++];
                var closed = false;
                while (i < sql.Length)
                {
                    var next = sql[i++];
                    if (next == '\\' && quote == '\'')
                    {
                        // Plain backslashes can have different meaning with standard_conforming_strings=off.
                        if (!escape || i >= sql.Length) return null;
                        i++;
                    }
                    else if (next == quote)
                    {
                        if (i < sql.Length && sql[i] == quote) i++;
                        else { closed = true; break; }
                    }
                }
                if (!closed) return null;
                output.Add(new(quote == '"' ? Kind.Name : Kind.Literal, ""));
            }
            else if (c == '$' && DollarDelimiter(i) is { } delimiter)
            {
                var close = sql.IndexOf(delimiter, i + delimiter.Length, StringComparison.Ordinal);
                if (close < 0) return null;
                i = close + delimiter.Length;
                output.Add(new(Kind.Literal, ""));
            }
            else if (IdentifierStart(c))
            {
                var start = i++;
                while (i < sql.Length && (IdentifierPart(sql[i]) || sql[i] == '$')) i++;
                output.Add(new(Kind.Word, sql[start..i].ToUpperInvariant()));
            }
            else
            {
                if (c == '\0') return null;
                output.Add(new(Kind.Symbol, c.ToString()));
                i++;
            }
        }
        return groups.Count == 1 ? root : null;

        bool Pair(int pos, char first, char second) => pos + 1 < sql.Length && sql[pos] == first && sql[pos + 1] == second;
        string? DollarDelimiter(int start)
        {
            var p = start + 1;
            if (p < sql.Length && IdentifierStart(sql[p])) while (p < sql.Length && IdentifierPart(sql[p])) p++;
            return p < sql.Length && sql[p] == '$' ? sql[start..(p + 1)] : null;
        }
    }

    private static bool IdentifierStart(char c) => char.IsLetter(c) || c == '_' || c >= 128;
    private static bool IdentifierPart(char c) => IdentifierStart(c) || char.IsAsciiDigit(c);
}
