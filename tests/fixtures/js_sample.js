function risky() {
  // eslint-disable-next-line no-eval
  eval("1+1");

  const unused = 1; // eslint-disable-line no-unused-vars

  /* eslint-disable no-console */
  console.log("debug");
  /* eslint-enable no-console */
}
