#!/usr/bin/env python3
# 生成 sqlite_reader / browser_history 测试用的真实 SQLite fixture。
#
# 为什么用真库而不是手写字节：本解析器要读的是浏览器写出来的文件，而「我以为的格式」
# 和「SQLite 实际写出来的格式」不是一回事。手写字节的测试只能证明解析器和我的理解
# 一致，证明不了它和 SQLite 一致——overflow 阈值、interior 页布局、serial type 这几处
# 恰恰是最容易理解错又最不容易发现的。
#
# 重新生成（Windows 上路径按实际 python 位置调整）：
#   python collector/forensics/testdata/gen_browser_fixtures.py
#
# 生成结果需要人工核对的点：fixture 里刻意放了超长 title（触发 overflow page）
# 和几百行记录（触发 interior page），改动本脚本时不要把这两个性质去掉。

import os
import sqlite3

HERE = os.path.dirname(os.path.abspath(__file__))

# Chrome 时间：1601-01-01 UTC 起的微秒数。
CHROME_EPOCH_DIFF = 11644473600 * 1000000


def chrome_time(unix_seconds):
    return int(unix_seconds * 1000000) + CHROME_EPOCH_DIFF


def firefox_time(unix_seconds):
    return int(unix_seconds * 1000000)


# 2026-03-14 09:30:00 UTC 附近的几个固定时刻，写死以便测试断言可复现。
T0 = 1773480600


def build_chrome(path):
    if os.path.exists(path):
        os.remove(path)
    db = sqlite3.connect(path)
    db.execute("PRAGMA page_size=4096")
    db.execute("PRAGMA journal_mode=DELETE")
    c = db.cursor()
    # 与 Chrome 实际 schema 保持一致（含那些本解析器用不到的列），
    # 用来验证「按列名取值」在列很多、顺序陌生时依然正确。
    c.execute("""CREATE TABLE urls(id INTEGER PRIMARY KEY AUTOINCREMENT,url LONGVARCHAR,
        title LONGVARCHAR,visit_count INTEGER DEFAULT 0 NOT NULL,
        typed_count INTEGER DEFAULT 0 NOT NULL,last_visit_time INTEGER NOT NULL,
        hidden INTEGER DEFAULT 0 NOT NULL)""")
    c.execute("""CREATE TABLE downloads (id INTEGER PRIMARY KEY,guid VARCHAR NOT NULL,
        current_path LONGVARCHAR NOT NULL,target_path LONGVARCHAR NOT NULL,
        start_time INTEGER NOT NULL,received_bytes INTEGER NOT NULL,
        total_bytes INTEGER NOT NULL,state INTEGER NOT NULL,danger_type INTEGER NOT NULL,
        interrupt_reason INTEGER NOT NULL,hash BLOB NOT NULL,end_time INTEGER NOT NULL,
        opened INTEGER NOT NULL,last_access_time INTEGER NOT NULL,transient INTEGER NOT NULL,
        referrer VARCHAR NOT NULL,site_url VARCHAR NOT NULL,tab_url VARCHAR NOT NULL,
        tab_referrer_url VARCHAR NOT NULL,http_method VARCHAR NOT NULL,
        by_ext_id VARCHAR NOT NULL,by_ext_name VARCHAR NOT NULL,etag VARCHAR NOT NULL,
        last_modified VARCHAR NOT NULL,mime_type VARCHAR(255) NOT NULL,
        original_mime_type VARCHAR(255) NOT NULL)""")
    c.execute("""CREATE TABLE downloads_url_chains (id INTEGER NOT NULL,
        chain_index INTEGER NOT NULL,url LONGVARCHAR NOT NULL,
        PRIMARY KEY (id, chain_index))""")

    urls = [
        # (url, title, visit_count, typed_count, unix_time)
        ("https://www.baidu.com/", "百度一下，你就知道", 42, 3, T0),
        ("https://github.com/torvalds/linux", "torvalds/linux", 7, 0, T0 + 60),
        # 超长标题：单条记录远超一页，强制走 overflow page 链。
        ("https://example.com/long", "长" * 6000, 1, 0, T0 + 120),
        ("http://192.168.31.77:8888/shell.jsp", "shell", 3, 3, T0 + 180),
        ("https://pan.example.net/s/aBcD1234", "分享", 1, 1, T0 + 240),
        ("file:///C:/Windows/System32/config/SAM", "SAM", 1, 1, T0 + 300),
    ]
    for i, (u, t, vc, tc, ts) in enumerate(urls, start=1):
        c.execute("INSERT INTO urls VALUES (?,?,?,?,?,?,0)",
                  (i, u, t, vc, tc, chrome_time(ts)))
    # 填充到几百行，把 b-tree 撑出 interior page——只有叶子页的库测不到那条分支。
    for i in range(len(urls) + 1, 420):
        c.execute("INSERT INTO urls VALUES (?,?,?,?,?,?,0)",
                  (i, "https://news.example.com/article/%d" % i,
                   "新闻标题 %d 正常内容占位" % i, 1, 0, chrome_time(T0 + i)))

    def dl(i, target, start, received, total, danger, opened, referrer, tab_url, mime):
        c.execute("INSERT INTO downloads VALUES (?,?,?,?,?,?,?,1,?,0,X'',?,?,?,0,?,'',?,'','GET','','','','',?,?)",
                  (i, "guid-%04d" % i, target, target, chrome_time(start), received, total,
                   danger, chrome_time(start + 5), opened, chrome_time(start + 9),
                   referrer, tab_url, mime, mime))

    dl(1, r"C:\Users\zhangsan\Downloads\ChromeSetup.exe", T0, 1234567, 1234567, 0, 1,
       "https://www.google.com/chrome/", "https://www.google.com/chrome/",
       "application/x-msdownload")
    dl(2, r"C:\Users\zhangsan\Downloads\mimikatz.exe", T0 + 3600, 1200000, 1200000, 0, 0,
       "", "http://45.61.136.11/tools/", "application/octet-stream")
    dl(3, r"C:\inetpub\wwwroot\upload\cmd.aspx", T0 + 7200, 3120, 3120, 0, 0,
       "", "http://45.61.136.11/", "text/plain")
    dl(4, r"C:\Users\zhangsan\Downloads\发票明细.pdf.exe", T0 + 10800, 88000, 88000, 0, 1,
       "https://mail.example.com/", "https://mail.example.com/", "application/x-msdownload")
    dl(5, r"C:\Users\zhangsan\Documents\年度报表.xlsx", T0 + 14400, 45000, 45000, 0, 1,
       "https://oa.example.com/", "https://oa.example.com/",
       "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet")
    for i, (cid, u) in enumerate([
        (1, "https://dl.google.com/chrome/ChromeSetup.exe"),
        (2, "http://45.61.136.11/tools/mimikatz.exe"),
        (3, "http://45.61.136.11/cmd.aspx"),
        (4, "https://cdn.example.org/attach/发票明细.pdf.exe"),
        (5, "https://oa.example.com/export/年度报表.xlsx"),
    ]):
        c.execute("INSERT INTO downloads_url_chains VALUES (?,0,?)", (cid, u))
    db.commit()
    db.close()
    print("wrote", path, os.path.getsize(path), "bytes")


def build_firefox(path):
    if os.path.exists(path):
        os.remove(path)
    db = sqlite3.connect(path)
    # 用 1024 的页大小：同样的长字段在小页上更早触发 overflow，
    # 顺带验证解析器没有把 4096 写死在某个阈值里。
    db.execute("PRAGMA page_size=1024")
    db.execute("PRAGMA journal_mode=DELETE")
    c = db.cursor()
    c.execute("""CREATE TABLE moz_places (id INTEGER PRIMARY KEY, url LONGVARCHAR,
        title LONGVARCHAR, rev_host LONGVARCHAR, visit_count INTEGER DEFAULT 0,
        hidden INTEGER DEFAULT 0 NOT NULL, typed INTEGER DEFAULT 0 NOT NULL,
        frecency INTEGER DEFAULT -1 NOT NULL, last_visit_date INTEGER, guid TEXT,
        foreign_count INTEGER DEFAULT 0 NOT NULL, url_hash INTEGER DEFAULT 0 NOT NULL,
        description TEXT, preview_image_url TEXT, origin_id INTEGER)""")
    c.execute("""CREATE TABLE moz_anno_attributes (id INTEGER PRIMARY KEY,
        name VARCHAR(32) UNIQUE NOT NULL)""")
    c.execute("""CREATE TABLE moz_annos (id INTEGER PRIMARY KEY, place_id INTEGER NOT NULL,
        anno_attribute_id INTEGER, content LONGVARCHAR, flags INTEGER DEFAULT 0,
        expiration INTEGER DEFAULT 0, type INTEGER DEFAULT 0, dateAdded INTEGER DEFAULT 0,
        lastModified INTEGER DEFAULT 0)""")

    places = [
        (1, "https://www.mozilla.org/", "Mozilla", 12, T0),
        # 内网 WebLogic 控制台：地址栏里留下的是重定向后的完整路径，
        # 这条用来验证「内网 IP + 管理后台」这条 medium 档判据。
        (2, "http://10.0.0.5:7001/console/login/LoginForm.jsp", "WebLogic Console", 4, T0 + 60),
        (3, "https://cdn.example.org/tools/frpc.zip", "frpc", 1, T0 + 120),
        (4, "https://zh.wikipedia.org/wiki/" + "维" * 900, "长条目", 1, T0 + 180),
    ]
    for pid, u, t, vc, ts in places:
        c.execute("INSERT INTO moz_places VALUES (?,?,?,'',?,0,1,100,?,'guid%d',0,0,NULL,NULL,NULL)"
                  % pid, (pid, u, t, vc, firefox_time(ts)))
    for i in range(5, 300):
        c.execute("INSERT INTO moz_places VALUES (?,?,?,'',1,0,0,10,?,?,0,0,NULL,NULL,NULL)",
                  (i, "https://blog.example.net/post/%d" % i, "文章 %d" % i,
                   firefox_time(T0 + i), "guid%d" % i))

    c.execute("INSERT INTO moz_anno_attributes VALUES (1,'downloads/destinationFileURI')")
    c.execute("INSERT INTO moz_anno_attributes VALUES (2,'downloads/metaData')")
    c.execute("INSERT INTO moz_annos VALUES (1,3,1,'file:///home/zhangsan/Downloads/frpc.zip',0,4,0,?,?)",
              (firefox_time(T0 + 121), firefox_time(T0 + 121)))
    c.execute("INSERT INTO moz_annos VALUES (2,3,2,'{\"state\":1,\"fileSize\":4194304}',0,4,0,?,?)",
              (firefox_time(T0 + 121), firefox_time(T0 + 121)))
    db.commit()
    db.close()
    print("wrote", path, os.path.getsize(path), "bytes")


if __name__ == "__main__":
    build_chrome(os.path.join(HERE, "chrome_history.db"))
    build_firefox(os.path.join(HERE, "firefox_places.db"))
