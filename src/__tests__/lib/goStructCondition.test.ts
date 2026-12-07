import { runScan } from "@/lib/scanner";
import { ensureTaintEngines } from "@/lib/engineWarmup";

// gorm parameterises a struct condition: the field values are bind arguments, not SQL text.

beforeAll(async () => { await ensureTaintEngines(120000); }, 150000);

const ids = (content: string) =>
  (runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: [{ path: "articles/routers.go", content }] }).files[0].risk_indicators ?? []);

const handler = (cond: string, load: string) => `package articles
import ("github.com/gin-gonic/gin"; "gorm.io/gorm")
func FindOne(db *gorm.DB, condition interface{}) (ArticleModel, error) {
  var m ArticleModel
  err := db.Where(condition).First(&m).Error
  return m, err
}
func ArticleRetrieve(c *gin.Context) {
  slug := c.Param("slug")
  ${load}
  m, _ := FindOne(db, ${cond})
  c.JSON(200, m)
}
`;

describe("Go struct conditions handed to a query helper", () => {
  it("are not SQL injection", () => {
    expect(ids(handler("&ArticleModel{Slug: slug}", ""))).not.toContain("sql-injection");
  });
  it("a request value built into SQL text still is", () => {
    const code = `package articles
import ("github.com/gin-gonic/gin"; "gorm.io/gorm")
func Search(c *gin.Context, db *gorm.DB) {
  q := c.Query("q")
  db.Raw("SELECT * FROM articles WHERE title = '" + q + "'").Scan(&rows)
}
`;
    expect(ids(code)).toContain("sql-injection");
  });
});
