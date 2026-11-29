// Just enough of the Candid type syntax to compare the types in src/candid.ts with canisters/registry/registry.did.
// Both sides are read into one canonical text: named types expanded, `blob` as `vec nat8`, fields and cases sorted
// by name (the IDL library lists them in the order of their hashes).

class Tokens {
  private readonly list: string[];
  private position = 0;

  constructor(text: string) {
    this.list = text.match(/[{};:]|[A-Za-z_][A-Za-z0-9_]*/g) ?? [];
  }

  peek(): string | undefined {
    return this.list[this.position];
  }

  next(): string {
    const token = this.list[this.position++];
    if (token === undefined) throw new Error("the type ends too soon");
    return token;
  }
}

/** The `type Name = body;` lines of a .did file. */
export function typeDeclarations(did: string): Map<string, string> {
  const declarations = new Map<string, string>();
  for (const match of did.matchAll(/^type (\w+) = (.*);$/gm)) declarations.set(match[1], match[2]);
  return declarations;
}

export function canonical(expression: string, declarations: Map<string, string>): string {
  return parse(new Tokens(expression), declarations);
}

function parse(tokens: Tokens, declarations: Map<string, string>): string {
  const word = tokens.next();
  switch (word) {
    case "opt":
    case "vec":
      return `${word} ${parse(tokens, declarations)}`;
    case "blob":
      return "vec nat8";
    case "record":
    case "variant": {
      tokens.next(); // {
      const fields: [string, string][] = [];
      while (tokens.peek() !== "}") {
        const name = tokens.next();
        let type = "null";
        if (tokens.peek() === ":") {
          tokens.next();
          type = parse(tokens, declarations);
        }
        fields.push([name, type]);
        if (tokens.peek() === ";") tokens.next();
      }
      tokens.next(); // }
      fields.sort(([a], [b]) => (a < b ? -1 : 1));
      return `${word} {${fields.map(([name, type]) => `${name}:${type}`).join(";")}}`;
    }
    default: {
      const body = declarations.get(word);
      return body === undefined ? word : parse(new Tokens(body), declarations);
    }
  }
}
