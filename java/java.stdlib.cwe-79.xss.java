import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpHandler;
import com.sun.net.httpserver.HttpServer;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.io.Writer;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import javax.xml.stream.XMLOutputFactory;
import javax.xml.stream.XMLStreamException;
import javax.xml.stream.XMLStreamWriter;

class GuestbookServer {

    public static void main(String[] args) throws IOException {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 8080), 0);

        server.createContext("/search", new SearchHandler());
        server.createContext("/back", new BackLinkHandler());
        server.createContext("/comment", new CommentPreviewHandler());
        server.createContext("/profile", new ProfileHandler());
        server.createContext("/missing", new NotFoundHandler());

        // Must match: handler written as a lambda, so the exchange has no declared type.
        server.createContext("/hello", exchange -> {
            String name = exchange.getRequestURI().getQuery();
            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream os = exchange.getResponseBody()) {
                // ruleid: java.stdlib.cwe-79.xss
                os.write(("<h1>Hello " + name + "</h1>").getBytes(StandardCharsets.UTF_8));
            }
        });

        server.createContext("/about", new AboutHandler());
        server.createContext("/page", new PageNumberHandler());
        server.createContext("/share", new ShareLinkHandler());
        server.createContext("/card", new CardHandler());
        server.createContext("/echo", new PlainTextHandler());
        server.createContext("/greeting", new GreetingHandler());
        server.createContext("/save", new SaveCommentHandler());

        server.start();
    }

    // ---------------------------------------------------------------------
    // Cases that must match
    // ---------------------------------------------------------------------

    /** Query string, passed through local variables and a byte array. */
    static class SearchHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String query = exchange.getRequestURI().getQuery();
            String html = "<html><body><p>Results for " + query + "</p></body></html>";
            byte[] body = html.getBytes(StandardCharsets.UTF_8);

            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                // ruleid: java.stdlib.cwe-79.xss
                os.write(body);
            }
        }
    }

    /** Request header, written into an attribute through a PrintWriter. */
    static class BackLinkHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String referer = exchange.getRequestHeaders().getFirst("Referer");

            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, 0);
            try (PrintWriter out = new PrintWriter(
                    new OutputStreamWriter(exchange.getResponseBody(), StandardCharsets.UTF_8))) {
                out.println("<!DOCTYPE html>");
                // ruleid: java.stdlib.cwe-79.xss
                out.println("<a href=\"" + referer + "\">Back</a>");
            }
        }
    }

    /** Form body, read through a BufferedReader and assembled in a StringBuilder. */
    static class CommentPreviewHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            BufferedReader reader = new BufferedReader(
                    new InputStreamReader(exchange.getRequestBody(), StandardCharsets.UTF_8));
            String comment = URLDecoder.decode(reader.readLine(), StandardCharsets.UTF_8);

            StringBuilder page = new StringBuilder();
            page.append("<html><body><blockquote>");
            page.append(comment);
            page.append("</blockquote></body></html>");

            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, 0);
            try (Writer writer = new OutputStreamWriter(exchange.getResponseBody(), StandardCharsets.UTF_8)) {
                // ruleid: java.stdlib.cwe-79.xss
                writer.write(page.toString());
            }
        }
    }

    /** Query parameter, read by one helper method and put into HTML by another. */
    static class ProfileHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String nickname = readNickname(exchange);
            String page = renderProfile(nickname);

            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream os = exchange.getResponseBody()) {
                // ruleid: java.stdlib.cwe-79.xss
                os.write(page.getBytes(StandardCharsets.UTF_8));
            }
        }

        private static String readNickname(HttpExchange exchange) {
            String rawQuery = exchange.getRequestURI().getRawQuery();
            String value = rawQuery.substring(rawQuery.indexOf('=') + 1);
            return URLDecoder.decode(value, StandardCharsets.UTF_8);
        }

        private static String renderProfile(String nickname) {
            return String.format("<html><body><h1>%s</h1></body></html>", nickname);
        }
    }

    /** Request path in an error page. No Content-Type is set, so browsers sniff the body as HTML. */
    static class NotFoundHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String path = exchange.getRequestURI().getPath();
            String html = "<html><body><p>No page at " + path + "</p></body></html>";

            exchange.sendResponseHeaders(404, 0);
            // ruleid: java.stdlib.cwe-79.xss
            exchange.getResponseBody().write(html.getBytes(StandardCharsets.UTF_8));
            exchange.close();
        }
    }

    // ---------------------------------------------------------------------
    // Cases that must not match
    // ---------------------------------------------------------------------

    /** Constant: the page contains no request data. */
    static class AboutHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String html = "<html><body><h1>About this guestbook</h1></body></html>";

            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream os = exchange.getResponseBody()) {
                // ok: java.stdlib.cwe-79.xss
                os.write(html.getBytes(StandardCharsets.UTF_8));
            }
        }
    }

    /** Sanitized value: the input is parsed to an int and cannot carry markup. */
    static class PageNumberHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            int page = Integer.parseInt(exchange.getRequestURI().getQuery());

            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream os = exchange.getResponseBody()) {
                // ok: java.stdlib.cwe-79.xss
                os.write(("<p>Page " + page + "</p>").getBytes(StandardCharsets.UTF_8));
            }
        }
    }

    /** Sanitized value: URL-encoded before it is placed in the query part of a quoted href. */
    static class ShareLinkHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String query = exchange.getRequestURI().getQuery();
            String encoded = URLEncoder.encode(query, StandardCharsets.UTF_8);
            String html = "<a href=\"/search?" + encoded + "\">Share this search</a>";

            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream os = exchange.getResponseBody()) {
                // ok: java.stdlib.cwe-79.xss
                os.write(html.getBytes(StandardCharsets.UTF_8));
            }
        }
    }

    /** Safe API: XMLStreamWriter escapes attribute values and character content. */
    static class CardHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String name = exchange.getRequestURI().getQuery();

            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream os = exchange.getResponseBody()) {
                XMLStreamWriter xml = XMLOutputFactory.newInstance().createXMLStreamWriter(os, "UTF-8");
                xml.writeStartElement("p");
                // ok: java.stdlib.cwe-79.xss
                xml.writeAttribute("title", name);
                // ok: java.stdlib.cwe-79.xss
                xml.writeCharacters(name);
                xml.writeEndElement();
                xml.flush();
            } catch (XMLStreamException e) {
                throw new IOException(e);
            }
        }
    }

    /** Safe variant: plain text with sniffing disabled, so the browser does not parse it as HTML. */
    static class PlainTextHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String query = exchange.getRequestURI().getQuery();

            exchange.getResponseHeaders().set("Content-Type", "text/plain; charset=utf-8");
            exchange.getResponseHeaders().set("X-Content-Type-Options", "nosniff");
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream os = exchange.getResponseBody()) {
                // ok: java.stdlib.cwe-79.xss
                os.write(("You sent: " + query).getBytes(StandardCharsets.UTF_8));
            }
        }
    }

    /** The request value only selects between constants and never reaches the page. */
    static class GreetingHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            String language = exchange.getRequestHeaders().getFirst("Accept-Language");
            String greeting = "de".equals(language) ? "Willkommen" : "Welcome";

            exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
            exchange.sendResponseHeaders(200, 0);
            try (OutputStream os = exchange.getResponseBody()) {
                // ok: java.stdlib.cwe-79.xss
                os.write(("<h1>" + greeting + "</h1>").getBytes(StandardCharsets.UTF_8));
            }
        }
    }

    /** The request body is written to a file, not to the HTTP response. */
    static class SaveCommentHandler implements HttpHandler {
        @Override
        public void handle(HttpExchange exchange) throws IOException {
            byte[] comment = exchange.getRequestBody().readAllBytes();
            Path target = Files.createTempFile("comment-", ".txt");
            try (OutputStream file = Files.newOutputStream(target)) {
                // ok: java.stdlib.cwe-79.xss
                file.write(comment);
            }
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
        }
    }
}
