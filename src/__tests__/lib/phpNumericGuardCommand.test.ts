import { runScan } from "@/lib/scanner";

// The line-based PHP command-injection check follows a request value into shell_exec. DVWA's "impossible" level
// proves each octet numeric first and rebuilds the address from them, which is safe; the "low" level is not.

const scan = (body: string) => {
  const r = runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: [{ path: "app/exec.php", content: `<?php\n${body}\n` }] });
  return r.files[0].risk_indicators ?? [];
};
const flagged = (body: string) => scan(body).includes("command-injection");

const GUARDED = `
if( isset( $_POST[ 'Submit' ] ) ) {
	$target = $_REQUEST[ 'ip' ];
	$octet = explode( ".", $target );
	if( ( is_numeric( $octet[0] ) ) && ( is_numeric( $octet[1] ) ) ) {
		$target = $octet[0] . '.' . $octet[1];
		$cmd = shell_exec( 'ping  -c 4 ' . $target );
	}
}`;

describe("PHP named-taint command injection", () => {
  it("still flags a request value reaching shell_exec", () => {
    expect(flagged(`$target = $_REQUEST['ip'];\n$cmd = shell_exec('ping -c 4 ' . $target);`)).toBe(true);
  });

  it("is quiet when the address is rebuilt from octets an enclosing is_numeric() guard checked", () => {
    expect(flagged(GUARDED)).toBe(false);
  });

  it("still flags when the guard is an alternative (||), which lets a non-numeric value through", () => {
    expect(flagged(GUARDED.replace("&&", "||"))).toBe(true);
  });

  it("still flags when the value is not the checked one", () => {
    expect(flagged(GUARDED.replace("$target = $octet[0] . '.' . $octet[1];", "$target = $_REQUEST['other'];"))).toBe(true);
  });

  it("still flags when the command is outside the guarded block", () => {
    expect(flagged(`
$target = $_REQUEST['ip'];
$octet = explode( ".", $target );
if( is_numeric( $octet[0] ) ) {
	$x = 1;
}
$cmd = shell_exec( 'ping ' . $target );`)).toBe(true);
  });
});
