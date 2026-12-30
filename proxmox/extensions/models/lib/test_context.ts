import { createModelTestContext } from "jsr:@systeminit/swamp-testing@0.20260604.20";

/**
 * createModelTestContext, with its context typed as the model's methods take it
 * (swamp-testing types globalArgs loosely). Each test file names its context
 * type once: `const testContext = typedTestContext<Ctx>();`.
 */
export function typedTestContext<Ctx>() {
  return (options: Parameters<typeof createModelTestContext>[0]) => {
    const r = createModelTestContext(options);
    return { ...r, context: r.context as unknown as Ctx };
  };
}
