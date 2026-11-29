import { runScan } from "@/lib/scanner";

/**
 * Precision: a class's own name (getClass().getSimpleName(), getName() after getClass(), ...) is an identifier, so printing it is not
 * reflected XSS even when the object came from a deserialized request body. The deserialization itself, and any other tainted output, are
 * still reported. (The live demo's ImportServlet sample showed this false positive.)
 */
const servlet = (printed: string, decl = "Object order = in.readObject();") => `package app;

import java.io.IOException;
import java.io.ObjectInputStream;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class ImportServlet extends HttpServlet {
    @Override
    protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
        ObjectInputStream in = new ObjectInputStream(request.getInputStream());
        try {
            ${decl}
            response.getWriter().println(${printed});
        } catch (ClassNotFoundException e) {
            response.sendError(400);
        }
    }
}
`;
const ids = (code: string) =>
  runScan({ repo: "t", pr_number: 1, commit_sha: "a", branch: "main", files: [{ path: "src/main/java/app/ImportServlet.java", content: code }] })
    .files[0].indicators.filter(i => i.id === "xss" || i.id === "insecure-deserialization").map(i => i.id);

describe("the live demo's ImportServlet", () => {
  it("reports the deserialization and not an XSS for printing the class name", () => {
    const found = ids(servlet("\"imported \" + order.getClass().getSimpleName()"));
    expect(found).toContain("insecure-deserialization");
    expect(found).not.toContain("xss");
  });
});

describe("a class name is not markup", () => {
  it("getSimpleName, getCanonicalName, getTypeName", () => {
    for (const m of ["getSimpleName", "getCanonicalName", "getTypeName"]) expect(ids(servlet(`order.getClass().${m}()`))).not.toContain("xss");
  });
  it("getName directly after getClass()", () => {
    expect(ids(servlet("order.getClass().getName()"))).not.toContain("xss");
  });
});

describe("still reported", () => {
  it("printing the deserialized object itself", () => {
    expect(ids(servlet("order"))).toContain("xss");
  });
  it("printing its string form", () => {
    expect(ids(servlet("order.toString()"))).toContain("xss");
  });
  it("a bare getName() on a deserialized object is a user-controlled string, not a class name", () => {
    expect(ids(servlet("h.getName()", "Holder h = (Holder) in.readObject();"))).toContain("xss");
  });
  it("a request parameter, and its concatenation with a class name", () => {
    const code = servlet("request.getParameter(\"q\")");
    expect(ids(code)).toContain("xss");
    expect(ids(servlet("request.getParameter(\"q\") + order.getClass().getSimpleName()"))).toContain("xss");
  });
  it("the deserialization stays reported whatever is printed", () => {
    expect(ids(servlet("order.getClass().getSimpleName()"))).toContain("insecure-deserialization");
  });
});
