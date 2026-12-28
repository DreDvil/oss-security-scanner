# Never infer a package removal from unavailable evidence or a different cataloger.
import "scope" as scope {search:"./"};

def inventory($product):
  if length != 1 or (.[0].artifacts|type) != "array" then error("Invalid SBOM") else .[0] end |
  # Both inventories are raw Syft output, including in an older baseline.
  reduce (.artifacts[] | select(($product and scope::ci_artifact) | not)) as $p ({};
    if ($p.name | type) != "string" or $p.name == "" then error("Invalid package") else
      .[[$p.type,$p.name,$p.version] | tojson] =
        "\($p.name)\(if $p.version then "@" + $p.version else "" end) · \($p.type // "?")"
    end);
.diff.sbom = (try (
  if .scanners.syft.status != "pass" or $prior[0].scanners.syft.status != "pass" or
     $prior[0].target.name != .target.name or .images.syft != $prior[0].images.syft
  then error("Not comparable") else . end |
  (.policy.view == "product-v1") as $product |
  ($before|inventory($product)) as $old | ($after|inventory($product)) as $new |
  {available:true,
   new:([$new|keys[] as $k|select($old[$k]==null)|$new[$k]]|sort),
   closed:([$old|keys[] as $k|select($new[$k]==null)|$old[$k]]|sort),
   persistent:([$new|keys[] as $k|select($old[$k]!=null)|$new[$k]]|sort)}
) catch {available:false,new:[],closed:[],persistent:[]})
