以PHP实现java DES/CBC/PKCS5Padding加密的过程为例：

```
function encrypt($input, $key, $iv) {
    $size = mcrypt_get_block_size ( MCRYPT_DES, MCRYPT_MODE_CBC ); //填充块的大小,单位为bite    初始向量iv的位数要和进行pading的分组块大小相等!!!
    $input = pkcs5_pad($input, $size);  //对明文进行字符填充
    $td = mcrypt_module_open(MCRYPT_DES, '', 'cbc', $iv);    //MCRYPT_DES代表用DES算法加解密;'cbc'代表使用cbc模式进行加解密.
    mcrypt_generic_init($td, $key, $iv);
    $data = mcrypt_generic($td, $input);    //对$input进行加密
    mcrypt_generic_deinit($td);
    mcrypt_module_close($td);
   // return $data;
    $data = base64_encode($data);   //对加密后的密文进行base64编码
    return $data;
}

function decrypt($str,$key,$iv)
{
    //return $str;
    $td = mcrypt_module_open(MCRYPT_DES, '', MCRYPT_MODE_CBC, $iv);
    mcrypt_generic_init($td, $key, $iv);

    $str = mdecrypt_generic($td, $str);
    $str = pkcs5_unpad( $str );
    return $str;
}

function pkcs5_pad ($text, $blocksize)
{
    $pad = $blocksize - (strlen($text) % $blocksize);
    return $text . str_repeat(chr($pad), $pad);
}

function pkcs5_unpad($text)
{
    $pad = ord ( $text {strlen ( $text ) - 1} );
    if ($pad > strlen ( $text )){
        return false;
    }

    if (strspn ( $text, chr ( $pad ), strlen ( $text ) - $pad ) != $pad){
        return false;
    }

    return substr ( $text, 0, - 1 * $pad );
}

function Hex2String($hex)
{
    $string = "";
    for($i = 0; $i < strlen ( $hex )-1; $i += 2)
    {
        $string .= chr(hexdec($hex[$i].$hex[$i+1]));
    }

    return $string;
}

//加密过程
$input = '{"idCard":"410504198906241544","name":"\u674e\u7b71\u5189","phone":"18079132009","orderId":3667,"type":1}';
$key = 'd9acc94d';
$iv = '5390cc7a';
$enc = encrypt($input,$key,$iv);
$str1 = strtoupper(bin2hex(base64_decode($enc)));//加密结果
//解密过程
$str2 = Hex2String(strtolower($str1));
$desRet = decrypt($str2);//解密结果

```

用openssl实现过程

```
$enc = base64_decode(openssl_encrypt($input,'des-cbc', $key, 0, $iv));//此操作相当于encrypt方法
$encRet = strtoupper(bin2hex(base64_decode($enc)));//加密结果

$dec = Hex2String(strtolower($encRet));
$decRet = openssl_decrypt(base64_encode($input,'des-cbc', $key, 0, $iv));//此操作相当于decrypt方法

```