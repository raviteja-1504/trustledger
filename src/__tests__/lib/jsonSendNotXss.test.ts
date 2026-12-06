import { runScan } from "@/lib/scanner";

// res.send({ ... }) / reply.send([ ... ]) answers JSON, which a browser does not run as markup.

const ids = (content: string) =>
  (runScan({ repo: "a/b", pr_number: 1, commit_sha: "x", files: [{ path: "app/server.js", content }] }).files[0].risk_indicators ?? []);

const fastify = (send: string) => `fastify.post('/p/:id', async function (request, reply) {\n  const { id } = request.params\n  ${send}\n})\n`;
const express = (send: string) => `app.get('/p/:id', function (req, res) {\n  ${send}\n})\n`;

describe("reflecting request data in a JSON reply", () => {
  it("is not XSS when the reply is an object or array literal", () => {
    expect(ids(fastify("reply.code(201).send({ data: `${id}` })"))).not.toContain("xss");
    expect(ids(fastify("reply.send([id])"))).not.toContain("xss");
    expect(ids(express("res.send({ echo: req.params.id })"))).not.toContain("xss");
  });
  it("is still XSS when the reply is a string or template built from the value", () => {
    expect(ids(fastify("reply.type('text/html').send(`<p>${id}</p>`)"))).toContain("xss");
    expect(ids(express("res.send('<p>' + req.params.id + '</p>')"))).toContain("xss");
  });
});
