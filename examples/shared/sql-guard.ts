const MAX_SQL_LENGTH = 2048;
const READ_START = /^(SELECT|WITH|EXPLAIN)\b/i;
const WRITE_WORD = /\b(INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|REPLACE|ATTACH|DETACH|VACUUM|REINDEX|INTO|TRIGGER|SAVEPOINT|RELEASE|ROLLBACK|BEGIN|COMMIT)\b/i;
const DANGEROUS_SQL = /\b(RECURSIVE|ZEROBLOB|RANDOMBLOB|LOAD_EXTENSION)\b/i;
const ALLOWED_PRAGMA = /^PRAGMA\s+(table_info|index_list|index_info|foreign_key_list)\s*\(\s*(?:"[A-Za-z_][A-Za-z0-9_]*"|'[A-Za-z_][A-Za-z0-9_]*'|[A-Za-z_][A-Za-z0-9_]*)\s*\)$/i;
const ALLOWED_PRAGMA_LIST = /^PRAGMA\s+table_list$/i;

function scanSql(sql: string): { statement: string; unscopedForKeywords: string } {
  let clean = '';
  let forKeywords = '';
  let i = 0;
  let seenSemicolon = false;

  while (i < sql.length) {
    const ch = sql[i]!;
    const next = sql[i + 1];

    // Single-quoted string literal
    if (ch === '\'') {
      if (seenSemicolon) throw new Error('Run one statement at a time');
      let j = i + 1;
      let closed = false;
      while (j < sql.length) {
        if (sql[j] === '\'') {
          if (sql[j + 1] === '\'') { j += 2; continue; }
          j++;
          closed = true;
          break;
        }
        j++;
      }
      if (!closed) throw new Error('Unterminated SQL string literal');
      clean += sql.slice(i, j);
      forKeywords += '\'\'';
      i = j;
      continue;
    }

    // Double-quoted identifier
    if (ch === '"') {
      if (seenSemicolon) throw new Error('Run one statement at a time');
      let j = i + 1;
      let closed = false;
      while (j < sql.length) {
        if (sql[j] === '"') {
          if (sql[j + 1] === '"') { j += 2; continue; }
          j++;
          closed = true;
          break;
        }
        j++;
      }
      if (!closed) throw new Error('Unterminated SQL identifier');
      const ident = sql.slice(i, j);
      clean += ident;
      forKeywords += ident;
      i = j;
      continue;
    }

    // Line comment
    if (ch === '-' && next === '-') {
      i += 2;
      while (i < sql.length && sql[i] !== '\n') i++;
      clean += ' ';
      forKeywords += ' ';
      continue;
    }

    // Block comment
    if (ch === '/' && next === '*') {
      const end = sql.indexOf('*/', i + 2);
      if (end === -1) throw new Error('Unterminated SQL comment');
      i = end + 2;
      clean += ' ';
      forKeywords += ' ';
      continue;
    }

    // Statement separator
    if (ch === ';') {
      if (seenSemicolon) throw new Error('Run one statement at a time');
      seenSemicolon = true;
      i++;
      continue;
    }

    if (seenSemicolon && !/\s/.test(ch)) {
      throw new Error('Run one statement at a time');
    }

    clean += ch;
    forKeywords += ch;
    i++;
  }

  return { statement: clean.trim(), unscopedForKeywords: forKeywords.trim() };
}

export function assertReadOnlySql(sql: string): string {
  if (typeof sql !== 'string') throw new Error('SQL must be a string');
  if (sql.length > MAX_SQL_LENGTH) throw new Error(`SQL exceeds maximum length of ${MAX_SQL_LENGTH} characters`);

  const { statement, unscopedForKeywords } = scanSql(sql);
  if (!statement) throw new Error('SQL is empty');

  if (/^PRAGMA\b/i.test(unscopedForKeywords)) {
    if (!ALLOWED_PRAGMA.test(statement) && !ALLOWED_PRAGMA_LIST.test(statement)) {
      throw new Error('That PRAGMA is not allowed in the explorer');
    }
    return statement;
  }

  const withoutExplain = unscopedForKeywords.replace(/^EXPLAIN\s+(QUERY\s+PLAN\s+)?/i, '');
  if (!READ_START.test(unscopedForKeywords) || WRITE_WORD.test(withoutExplain) || DANGEROUS_SQL.test(unscopedForKeywords)) {
    throw new Error('Explorer is read-only. Use SELECT, WITH, EXPLAIN, or table PRAGMA.');
  }
  return statement;
}
