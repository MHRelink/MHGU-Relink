// SPDX-License-Identifier: MIT
// Copyright (c) 2026 MHGU-Relink contributors
package io.github.mhsave;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.time.ZonedDateTime;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.parsers.ParserConfigurationException;

import okhttp3.Credentials;
import okhttp3.HttpUrl;
import okhttp3.MediaType;
import okhttp3.OkHttpClient;
import okhttp3.Request;
import okhttp3.RequestBody;
import okhttp3.Response;
import okhttp3.ResponseBody;

import org.w3c.dom.Document;
import org.w3c.dom.Element;
import org.w3c.dom.NodeList;
import org.xml.sax.SAXException;

/**
 * Minimal JianguoYun (坚果云) WebDAV client for cloud saves.
 *
 * <p>The server and the root folder are fixed; only {@code MHGU} or {@code MHXX} can be selected
 * under it. Every request uses Basic auth, refuses redirects, asks for identity encoding and has a
 * 15 s connect / 180 s overall limit. Responses are size-capped. Uploads use
 * {@code If-None-Match: *} (never overwrite) and are read back for a byte comparison.</p>
 *
 * <p>This class is independent MIT code: XML, ZIP and WebDAV handling were written for
 * MHGU-Relink. No credentials are ever logged.</p>
 */
public final class WebDavClient {
    public static final String BASE = "https://dav.jianguoyun.com/dav/";
    public static final String ROOT = "MH存档";
    public static final String FOLDER_MHGU = "MHGU";
    public static final String FOLDER_MHXX = "MHXX";

    private static final long CONNECT_SECONDS = 15;
    private static final long CALL_SECONDS = 180;
    private static final int MAX_DOWNLOAD = 16 * 1024 * 1024;
    private static final int MAX_XML = 2 * 1024 * 1024;
    private static final int MAX_ITEMS = 500;
    private static final Pattern DTD = Pattern.compile("<!\\s*(DOCTYPE|ENTITY)", Pattern.CASE_INSENSITIVE);
    private static final MediaType XML = MediaType.parse("application/xml; charset=utf-8");
    private static final MediaType ZIP = MediaType.parse("application/zip");
    private static final String PROPFIND =
            "<?xml version=\"1.0\" encoding=\"utf-8\"?>"
                    + "<d:propfind xmlns:d=\"DAV:\"><d:prop>"
                    + "<d:displayname/><d:getcontentlength/><d:getlastmodified/>"
                    + "<d:resourcetype/>"
                    + "</d:prop></d:propfind>";

    /** One file in the cloud folder. */
    public static final class Item {
        public final String name;
        public final String modified;
        public final long modifiedAt;
        public final long size;

        Item(String name, String modified, long modifiedAt, long size) {
            this.name = name;
            this.modified = modified;
            this.modifiedAt = modifiedAt;
            this.size = size;
        }
    }

    private final OkHttpClient http;
    private final String authorization;

    public WebDavClient(String user, String password) {
        this.authorization = Credentials.basic(user == null ? "" : user,
                password == null ? "" : password, StandardCharsets.UTF_8);
        this.http = new OkHttpClient.Builder()
                .connectTimeout(CONNECT_SECONDS, TimeUnit.SECONDS)
                .readTimeout(CALL_SECONDS, TimeUnit.SECONDS)
                .writeTimeout(CALL_SECONDS, TimeUnit.SECONDS)
                .callTimeout(CALL_SECONDS, TimeUnit.SECONDS)
                .followRedirects(false)
                .followSslRedirects(false)
                .build();
    }

    /** Checks the account with a Depth 0 PROPFIND on the WebDAV root. */
    public void test() throws IOException {
        HttpUrl url = HttpUrl.get(BASE);
        Request request = request(url).method("PROPFIND",
                RequestBody.create(PROPFIND, XML)).header("Depth", "0").build();
        try (Response response = http.newCall(request).execute()) {
            refuseRedirect(response);
            if (response.code() == 207 || response.code() == 200) {
                drain(response.body(), 64 * 1024);
                return;
            }
            throw httpError("连接", response);
        }
    }

    /** Lists the files in {@code MHGU} or {@code MHXX}, newest first. */
    public List<Item> list(String folder) throws IOException {
        requireFolder(folder);
        HttpUrl dir = folderUrl(folder);
        Request request = request(dir).method("PROPFIND",
                RequestBody.create(PROPFIND, XML)).header("Depth", "1").build();
        try (Response response = http.newCall(request).execute()) {
            refuseRedirect(response);
            if (response.code() == 404)
                throw new IOException("未找到 /" + ROOT + "/" + folder + "（HTTP 404），请确认账号和云端目录。");
            if (response.code() != 207 && response.code() != 200) throw httpError("读取云端列表", response);
            byte[] xml = readCapped(response.body(), MAX_XML);
            return parseList(xml, dir);
        }
    }

    /**
     * Uploads {@code zip} as {@code name}. The file is never overwritten; after a successful PUT
     * it is downloaded again and compared byte for byte.
     */
    public void upload(String folder, String name, byte[] zip) throws IOException {
        requireFolder(folder);
        requireName(name);
        if (zip == null || zip.length == 0) throw new IOException("没有可上传的数据。");
        if (zip.length > MAX_DOWNLOAD) throw new IOException("上传的数据太大（上限 " + MAX_DOWNLOAD + " 字节）。");
        ensureFolder(folder);

        HttpUrl target = fileUrl(folder, name);
        Request put = request(target)
                .header("If-None-Match", "*")
                .put(RequestBody.create(zip, ZIP))
                .build();
        Response response = http.newCall(put).execute();
        try {
            refuseRedirect(response);
            int code = response.code();
            if (code == 412) throw new IOException("云端已有同名文件，未覆盖（HTTP 412）：" + name);
            if (code < 200 || code >= 300) throw httpError("上传", response);
        } finally {
            response.close();
        }

        byte[] readBack = download(folder, name);
        if (!Arrays.equals(readBack, zip)) {
            throw new IOException("上传后的文件与本地不一致，请刷新列表确认，不要重复上传。");
        }
    }

    /** Downloads {@code name} with a 16 MiB cap. */
    public byte[] download(String folder, String name) throws IOException {
        requireFolder(folder);
        requireName(name);
        HttpUrl target = fileUrl(folder, name);
        Request get = request(target).get().build();
        try (Response response = http.newCall(get).execute()) {
            refuseRedirect(response);
            if (response.code() == 404) throw new IOException("云端没有这个文件（HTTP 404）：" + name);
            if (response.code() != 200) throw httpError("下载", response);
            return readCapped(response.body(), MAX_DOWNLOAD);
        }
    }

    // ---- requests and URLs

    private Request.Builder request(HttpUrl url) {
        return new Request.Builder()
                .url(url)
                .header("Authorization", authorization)
                .header("Accept-Encoding", "identity")
                .header("User-Agent", "MHGU-Relink");
    }

    private static HttpUrl rootUrl() {
        return HttpUrl.get(BASE + ROOT + "/");
    }

    private static HttpUrl folderUrl(String folder) {
        return HttpUrl.get(BASE + ROOT + "/" + folder + "/");
    }

    private static HttpUrl fileUrl(String folder, String name) {
        return folderUrl(folder).newBuilder().addPathSegment(name).build();
    }

    private void ensureFolder(String folder) throws IOException {
        mkcol(rootUrl());
        mkcol(folderUrl(folder));
    }

    private void mkcol(HttpUrl url) throws IOException {
        Request request = request(url).method("MKCOL", RequestBody.create(new byte[0], null)).build();
        try (Response response = http.newCall(request).execute()) {
            refuseRedirect(response);
            int code = response.code();
            if (code == 200 || code == 201 || code == 204 || code == 405) return;
            throw httpError("创建云端文件夹", response);
        }
    }

    private static void requireFolder(String folder) throws IOException {
        if (!FOLDER_MHGU.equals(folder) && !FOLDER_MHXX.equals(folder)) {
            throw new IOException("云端子文件夹只能是 MHGU 或 MHXX。");
        }
    }

    private static void requireName(String name) throws IOException {
        if (name == null || name.isEmpty() || name.length() > 256) throw new IOException("文件名不正确。");
        if (name.indexOf('/') >= 0 || name.indexOf('\\') >= 0 || name.indexOf('\0') >= 0
                || name.indexOf(':') >= 0 || name.equals(".") || name.equals("..")) {
            throw new IOException("文件名不安全：" + name);
        }
    }

    private static void refuseRedirect(Response response) throws IOException {
        if (response.isRedirect() || (response.code() >= 300 && response.code() < 400)) {
            throw new IOException("服务器要求重定向，已拒绝（HTTP " + response.code() + "）。");
        }
    }

    private IOException httpError(String action, Response response) {
        int code = response.code();
        String detail = "";
        try {
            detail = bodyText(response.body(), 2048);
        } catch (Exception ignored) {
            // (an unreadable error body is not important)
        }
        String message;
        if (code == 401) message = "账号或密码不对（HTTP 401）。";
        else if (code == 403) message = "服务器拒绝访问（HTTP 403）。";
        else if (code == 404) message = "云端路径不存在（HTTP 404）。";
        else if (code == 405) message = "服务器不接受这个操作（HTTP 405）。";
        else if (code == 507) message = "云端空间不足（HTTP 507）。";
        else message = action + "失败（HTTP " + code + "）。";
        if (!detail.isEmpty()) message += " " + detail;
        return new IOException(message);
    }

    // ---- response bodies

    private static byte[] readCapped(ResponseBody body, int cap) throws IOException {
        if (body == null) throw new IOException("服务器没有返回内容。");
        long declared = body.contentLength();
        if (declared > cap) throw new IOException("服务器返回的数据太大（上限 " + cap + " 字节）。");
        ByteArrayOutputStream out = new ByteArrayOutputStream((int) Math.min(Math.max(declared, 0), cap));
        byte[] buffer = new byte[1 << 16];
        int total = 0;
        try (InputStream in = body.byteStream()) {
            int n;
            while ((n = in.read(buffer)) > 0) {
                total += n;
                if (total > cap) throw new IOException("服务器返回的数据太大（上限 " + cap + " 字节）。");
                out.write(buffer, 0, n);
            }
        }
        return out.toByteArray();
    }

    private static void drain(ResponseBody body, int cap) throws IOException {
        if (body == null) return;
        try (InputStream in = body.byteStream()) {
            byte[] buffer = new byte[1 << 12];
            int total = 0;
            int n;
            while ((n = in.read(buffer)) > 0) {
                total += n;
                if (total > cap) return;
            }
        }
    }

    private static String bodyText(ResponseBody body, int cap) throws IOException {
        if (body == null) return "";
        try (InputStream in = body.byteStream()) {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            byte[] buffer = new byte[1024];
            int total = 0;
            int n;
            while (total < cap && (n = in.read(buffer)) > 0) {
                int keep = Math.min(n, cap - total);
                out.write(buffer, 0, keep);
                total += keep;
            }
            String text = new String(out.toByteArray(), StandardCharsets.UTF_8)
                    .replaceAll("[\\p{Cntrl}&&[^\\n\\t]]", "").trim();
            return text.length() > 300 ? text.substring(0, 300) : text;
        }
    }

    // ---- XML list parsing

    private static List<Item> parseList(byte[] xml, HttpUrl dir) throws IOException {
        Document document = parseXml(xml);
        NodeList responses = document.getElementsByTagNameNS("DAV:", "response");
        if (responses.getLength() == 0) responses = document.getElementsByTagNameNS("*", "response");
        if (responses.getLength() == 0) responses = document.getElementsByTagName("response");

        // Servers can emit upper- or lower-case hexadecimal escapes for the same
        // folder. Compare decoded segments, not an encoded prefix or a folded name.
        List<String> parent = dir.pathSegments();
        int depth = parent.size() - 1; // folderUrl ends in a slash
        if (depth < 1 || !parent.get(depth).isEmpty()) throw new IOException("云目录路径异常");
        if (!"multistatus".equals(document.getDocumentElement().getLocalName()))
            throw new IOException("坚果云返回的内容不是 WebDAV 目录列表");
        int unmatched = 0;
        List<Item> items = new ArrayList<>();
        for (int i = 0; i < responses.getLength() && items.size() < MAX_ITEMS; i++) {
            Element response = (Element) responses.item(i);
            String href = text(response, "href");
            if (href == null || href.trim().isEmpty()) continue;
            HttpUrl resolved;
            try {
                resolved = dir.resolve(href.trim());
            } catch (IllegalArgumentException e) {
                continue;
            }
            if (resolved == null) continue;
            if (hasCollection(response)) continue;
            if (!resolved.scheme().equals(dir.scheme()) || !resolved.host().equals(dir.host())
                    || resolved.port() != dir.port() || !resolved.username().isEmpty()
                    || !resolved.password().isEmpty() || resolved.query() != null
                    || resolved.fragment() != null) continue;
            List<String> segments = resolved.pathSegments();
            if (segments.size() != depth + 1 ||
                    !segments.subList(0, depth).equals(parent.subList(0, depth))) {
                if (href.toLowerCase(java.util.Locale.ROOT).endsWith(".zip")) unmatched++;
                continue;
            }
            String name = segments.get(segments.size() - 1);
            if (name.isEmpty() || name.equals(".") || name.equals("..") || name.length() > 256) continue;
            if (name.indexOf('/') >= 0 || name.indexOf('\\') >= 0 || name.indexOf('\0') >= 0
                    || name.indexOf(':') >= 0) continue;
            if (!name.toLowerCase(java.util.Locale.ROOT).endsWith(".zip")) continue;

            String modified = text(response, "getlastmodified");
            long modifiedAt = parseDate(modified);
            long size = parseLong(text(response, "getcontentlength"));
            items.add(new Item(name, modified == null ? "" : modified, modifiedAt, size));
        }

        if (items.isEmpty() && unmatched > 0)
            throw new IOException("收到 " + unmatched + " 个 ZIP，但路径与 /" + ROOT + "/" + parent.get(depth-1) + " 不匹配");
        items.sort(Comparator.comparingLong((Item item) -> item.modifiedAt).reversed()
                .thenComparing(item -> item.name, String.CASE_INSENSITIVE_ORDER));
        return items;
    }

    private static boolean hasCollection(Element response) {
        NodeList collections = response.getElementsByTagNameNS("DAV:", "collection");
        if (collections.getLength() == 0) collections = response.getElementsByTagNameNS("*", "collection");
        if (collections.getLength() == 0) collections = response.getElementsByTagName("collection");
        return collections.getLength() > 0;
    }

    private static String text(Element parent, String tag) {
        NodeList nodes = parent.getElementsByTagNameNS("DAV:", tag);
        if (nodes.getLength() == 0) nodes = parent.getElementsByTagNameNS("*", tag);
        if (nodes.getLength() == 0) nodes = parent.getElementsByTagName(tag);
        if (nodes.getLength() == 0) return null;
        String value = nodes.item(0).getTextContent();
        return value == null ? null : value.trim();
    }

    private static long parseDate(String value) {
        if (value == null || value.isEmpty()) return 0;
        try {
            return ZonedDateTime.parse(value, DateTimeFormatter.RFC_1123_DATE_TIME).toInstant().toEpochMilli();
        } catch (RuntimeException e) {
            return 0;
        }
    }

    private static long parseLong(String value) {
        if (value == null || value.isEmpty()) return 0;
        try {
            return Long.parseLong(value.trim());
        } catch (NumberFormatException e) {
            return 0;
        }
    }

    private static Document parseXml(byte[] xml) throws IOException {
        if (xml == null || xml.length == 0) throw new IOException("云端返回的列表是空的。");
        for (byte b : xml) if (b == 0) throw new IOException("云端列表包含 NUL，已拒绝。");
        if (DTD.matcher(new String(xml, StandardCharsets.UTF_8)).find()) {
            throw new IOException("云端列表包含 DTD/实体，已拒绝。");
        }

        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        factory.setNamespaceAware(true);
        // XInclude is off by default. Android parsers can throw even when asked to disable it.
        factory.setExpandEntityReferences(false);
        setFeature(factory, XMLConstants.FEATURE_SECURE_PROCESSING, true);
        setFeature(factory, "http://apache.org/xml/features/disallow-doctype-decl", true);
        setFeature(factory, "http://xml.org/sax/features/external-general-entities", false);
        setFeature(factory, "http://xml.org/sax/features/external-parameter-entities", false);
        setFeature(factory, "http://apache.org/xml/features/nonvalidating/load-external-dtd", false);

        try {
            DocumentBuilder builder = factory.newDocumentBuilder();
            builder.setEntityResolver((publicId, systemId) -> new org.xml.sax.InputSource(new ByteArrayInputStream(new byte[0])));
            return builder.parse(new ByteArrayInputStream(xml));
        } catch (ParserConfigurationException | SAXException e) {
            throw new IOException("云端列表的 XML 不正确，已拒绝。", e);
        }
    }

    private static void setFeature(DocumentBuilderFactory factory, String feature, boolean value) {
        try {
            factory.setFeature(feature, value);
        } catch (ParserConfigurationException | UnsupportedOperationException ignored) {
            // Android's parser does not know every Xerces feature; the explicit string checks above
            // still reject DTDs and entities.
        }
    }
}
