const NAMES = [
  "http://www.w3.org/2000/svg",
  "http://www.w3.org/1999/xlink",
  "http://www.w3.org/1999/xhtml",
  "http://www.w3.org/1998/Math/MathML",
  "http://www.w3.org/XML/1998/namespace",
  "http://www.w3.org/2000/xmlns/",
];

const ADDRESS = /(?:[a-z][a-z0-9+.-]*:)?\/\/[a-z0-9.-]+\.[a-z]{2,}[^\s"'`)<>\\]*/gi;

export function remoteUrls(text: string, allowed: string[] = []): string[] {
  const known = [...NAMES, ...allowed];
  return (text.match(ADDRESS) ?? []).filter(
    (url) => !known.some((name) => url === name || url.startsWith(name)),
  );
}
