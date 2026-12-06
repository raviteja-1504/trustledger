import { runScan } from "@/lib/scanner";

// `new SomeException("... " + id)` builds an error message; it does not load the record `id` names.

const bola = (ctor: string) => {
  const content = `package app;
import org.springframework.web.bind.annotation.*;
@RestController
public class OwnerController {
  @GetMapping("/owners/{ownerId}")
  public Object show(@PathVariable("ownerId") int ownerId) {
    throw new ${ctor}(ownerId);
  }
}
`;
  const f = runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: [{ path: "src/OwnerController.java", content }] }).files[0] as any;
  return (f.indicators as Array<{ id: string; detail: string }>).filter(i => i.id === "bola-missing-ownership-check" && /new /.test(i.detail));
};

describe("BOLA constructor sinks", () => {
  it("do not include exception constructors", () => {
    expect(bola("IllegalArgumentException")).toHaveLength(0);
    expect(bola("OwnerNotFoundError")).toHaveLength(0);
  });
  it("still include a constructor that receives the resource id", () => {
    expect(bola("UserProfile").length).toBeGreaterThan(0);
  });
});
