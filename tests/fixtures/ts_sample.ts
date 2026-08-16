export function parse(input: string): unknown {
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const value: any = JSON.parse(input);
  return value;
}
