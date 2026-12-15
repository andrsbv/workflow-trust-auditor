"""Exercise the offline casebook, downloadable patch and checklist on real generated files."""
import json
from pathlib import Path
import shutil

from playwright.sync_api import sync_playwright, expect

from build_casebook import FIXTURES, ROOT, scan_repository, verify_patch


def check(browser, width):
    page = browser.new_page(viewport={"width": width, "height": 880}, accept_downloads=True)
    errors = []
    page.on("pageerror", lambda e: errors.append(str(e)))
    page.on("request", lambda r: errors.append(r.url) if r.url.startswith(("http:", "https:")) else None)
    page.set_default_timeout(5000)

    def open_file(name):
        page.goto((ROOT / "docs" / name).as_uri())

    def fits():
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 1"), width
        assert not errors, errors

    open_file("composite-casebook.html")
    expect(page.locator(".delete")).to_have_count(1)
    expect(page.locator(".add")).to_have_count(3)
    fits()
    page.click("[data-mode=split]")
    expect(page.locator("#code.split .side")).to_have_count(2)
    expect(page.locator(".spacer")).to_have_count(2)
    expect(page.locator(".add")).to_have_count(3)
    if width > 700:
        assert page.locator(".delete").bounding_box()["y"] == page.locator(".add").first.bounding_box()["y"]
    else:
        assert page.locator(".before:visible").count() == 0
    page.check("#context")
    expect(page.locator(".gap").first).to_be_visible()
    fits()
    page.uncheck("#context")
    page.press("#code","d")
    expect(page.locator(".side")).to_have_count(0)
    for i, line in enumerate([8, 19, 12, 11]):
        page.locator("#route a").nth(i).click()
        expect(page.locator("#route [aria-current] small")).to_have_text("L" + str(line))
        expect(page.locator(".delete .num, .focus .num").first).to_have_text(str(line))
        assert page.locator("#source").get_attribute("href").endswith("#L" + str(line))
        fits()
    page.check("#context")
    expect(page.locator(".gap").first).to_be_visible()
    expect(page.locator(".add")).to_have_count(3)
    for key, line in (("1", 8), ("j", 19), ("k", 8), ("d", 11)):
        page.locator("#code").press(key)
        expect(page.locator("#route [aria-current] small")).to_have_text("L"+str(line))
    page.uncheck("#context")
    page.click("[data-mode=original]")
    expect(page.locator(".focus")).to_have_count(1)
    page.click("[data-mode=patched]")
    expect(page.locator("#outgoing")).to_have_text("TITLE in the environment")
    expect(page.locator(".focus")).to_have_count(3)
    expect(page.locator(".focus").last).to_contain_text('"$TITLE"')
    page.reload()
    expect(page.locator("[data-mode=patched]")).to_have_attribute("aria-pressed", "true")
    with page.expect_download() as download:
        page.click("#download")
    patch = Path(download.value.path()).read_text()
    verify_patch(patch, scan_repository(FIXTURES / "hardened"))
    fits()
    page.click('a[href="composite-hardened.html"]')
    expect(page.locator(".scope")).to_contain_text("1 resolved")
    expect(page.locator("#review")).to_be_hidden()
    fits()

    open_file("demo-report.html")
    expect(page.locator("#files button")).to_have_count(3)
    page.locator("#files button").filter(has_text="ci.yml").click()
    expect(page.locator("article:visible")).to_have_count(5)
    page.check("#pending")
    page.click("#nextPending")
    expect(page.locator("article").first).to_be_focused()
    page.locator("article input").first.check()
    expect(page.locator("article:visible")).to_have_count(4)
    expect(page.locator("article").nth(1)).to_be_focused()
    expect(page.locator("#files button").first).to_contain_text("4 / 5 pending")
    page.click("#undo")
    expect(page.locator("article:visible")).to_have_count(5)
    expect(page.locator("#completion")).to_have_attribute("value","0")
    page.click("#reset")
    expect(page.locator("article:visible")).to_have_count(7)
    fits()
    page.fill("#search", "WTA001")
    expect(page.locator("article:visible")).to_have_count(1)
    page.select_option("#severity", "medium")
    expect(page.locator("#empty")).to_be_visible()
    page.fill("#search", "")
    expect(page.locator("article:visible")).to_have_count(4)
    page.click("#reset")
    expect(page.locator("article:visible")).to_have_count(7)
    page.locator("article input").first.check()
    page.check("#pending")
    expect(page.locator("article:visible")).to_have_count(6)
    with page.expect_download() as saved:
        page.click("#save")
    checklist = Path(saved.value.path()).read_bytes()
    data = json.loads(checklist)
    assert data["marks"] == "1000000" and set(data) == {"report", "format", "marks"}
    fits()

    def load(data, result):
        with page.expect_file_chooser() as choose:
            page.click("#resume")
        choose.value.set_files({"name": "review.json", "mimeType": "application/json", "buffer": data})
        expect(page.locator("#status")).to_contain_text(result)

    page.reload()
    page.locator("article input").nth(1).check()
    load(checklist, "merged")
    expect(page.locator("#undo")).to_be_disabled()
    expect(page.locator("#completion")).to_have_attribute("value","2")
    expect(page.locator("article input:checked")).to_have_count(2)
    load(json.dumps(dict(data, marks="1000200")).encode(), "No marks changed")
    expect(page.locator("article input:checked")).to_have_count(2)
    page.locator("summary").first.click()
    fits()
    open_file("composite-risky.html")
    load(checklist, "No marks changed")
    expect(page.locator("article input:checked")).to_have_count(0)
    fits()
    page.close()
    print("Casebook and report OK", width)


if __name__ == "__main__":
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=shutil.which("google-chrome") or shutil.which("chromium"))
        for width in (1366, 390, 320):
            check(browser, width)
        browser.close()
