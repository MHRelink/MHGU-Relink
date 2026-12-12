// SPDX-License-Identifier: MIT
import io.github.mhsave.WebDavClient;
import okhttp3.HttpUrl;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.util.*;

public final class DavListTest {
    static String response(String href, boolean dir) {
        return "<d:response><d:href>"+href.replace("&","&amp;")+"</d:href>"+
            "<d:propstat><d:prop><d:resourcetype>"+(dir?"<d:collection/>":"")+"</d:resourcetype>"+
            "<d:getlastmodified>Sat, 12 Dec 2026 14:00:00 GMT</d:getlastmodified></d:prop>"+
            "<d:status>HTTP/1.1 200 OK</d:status></d:propstat></d:response>";
    }
    @SuppressWarnings("unchecked")
    static List<WebDavClient.Item> parse(String replies, HttpUrl dir) throws Exception {
        Method parser = WebDavClient.class.getDeclaredMethod("parseList",byte[].class,HttpUrl.class);
        parser.setAccessible(true);
        String xml="<d:multistatus xmlns:d=\"DAV:\">"+replies+"</d:multistatus>";
        return (List<WebDavClient.Item>)parser.invoke(null,xml.getBytes(StandardCharsets.UTF_8),dir);
    }
    public static void main(String[] args) throws Exception {
        List<String> names = args.length>0 ? Arrays.asList(args) : Arrays.asList("MHXX实机备份.zip","新 备份+1.ZIP","old & new.zip");
        int errors=0;
        for (String folder : new String[]{"MHGU","MHXX"}) {
            HttpUrl dir=HttpUrl.get(WebDavClient.BASE+"MH存档/"+folder+"/");
            String path=dir.encodedPath();
            String lower=path.replace("%E5%AD%98%E6%A1%A3","%e5%ad%98%e6%a1%a3");
            for(String prefix: new String[]{path,lower,"https://dav.jianguoyun.com"+lower,"/dav/MH存档/"+folder+"/",""}) {
                StringBuilder replies = new StringBuilder(response(path,true));
                for (String n:names) {
                    String encoded = dir.newBuilder().addPathSegment(n).build().encodedPath().substring(path.length());
                    replies.append(response(prefix+encoded,false));
                }
                replies.append(response("https://elsewhere.invalid"+path+"bad.zip",false))
                    .append(response(path+"extra/fake.zip",false)).append(response(path+"folder.zip",true))
                    .append(response("/dav/other/file.zip",false)).append(response(path+"bad%2Fname.zip",false));
                List<WebDavClient.Item> items=parse(replies.toString(),dir);
                Set<String> found=new HashSet<>();
                for(WebDavClient.Item item:items) {
                    if(item.modifiedAt<=0) throw new AssertionError("date");
                    found.add(item.name);
                }
                if (!found.equals(new HashSet<>(names)) || items.size()!=names.size()) errors++;
                System.out.println(folder+" "+prefix+" : "+items.size()+"/"+names.size());
            }
            if(!parse(response(path,true),dir).isEmpty())throw new AssertionError("empty");
        }
        if(errors!=0)throw new AssertionError("mismatches "+errors);
    }
}
