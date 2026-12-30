import ipaddress
import string
import unicodedata
import urllib.parse
from base64 import urlsafe_b64decode
from re import Match

import tldextract
from CommonServerPython import *


class URLError(Exception):
    pass


class URLType:
    """
    A class to represent an url and its parts
    """

    def __init__(self, raw_url: str):
        self.raw = raw_url
        self.scheme = ""
        self.user_info = ""
        self.hostname = ""
        self.port = ""
        self.path = ""
        self.query = ""
        self.fragment = ""

    def __str__(self):
        return (
            f"Scheme = {self.scheme}\nUser_info = {self.user_info}\nHostname = {self.hostname}\nPort = {self.port}\n"
            f"Path = {self.path}\nQuery = {self.query}\nFragment = {self.fragment}"
        )


class URLCheck:
    """
    This class will build and validate a URL based on "URL Living Standard" (https://url.spec.whatwg.org)
    """

    sub_delims = ("!", "$", "&", "'", "(", ")", "*", "+", ",", ";", "=")
    brackets = ('"', "'", "[", "]", "{", "}", "(", ")")

    bracket_pairs = {
        "{": "}",
        "(": ")",
        "[": "]",
        '"': '"',
        "'": "'",
    }

    no_fetch_extract = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

    @staticmethod
    def _repercent_control_chars(url: str) -> str:
        """
        Re-encodes control characters (C0, DEL and C1) back to their percent-encoded form.

        Decoding sequences such as %0D%0A into literal CRLF splits a single URL into several
        lines, which downstream turns one indicator into multiple malformed ones.
        Control characters are never legal raw in a URL, so re-encoding them is always safe.

        urllib.parse.quote is used rather than formatting the code point directly, so the
        non-ASCII C1 controls (U+0080-U+009F) are encoded as their UTF-8 bytes (e.g. "%C2%85")
        and therefore survive a round trip through urllib.parse.unquote.

        Args:
            url: The URL after percent-decoding

        Returns:
            The URL with every control character percent-encoded again
        """

        return "".join(urllib.parse.quote(char) if unicodedata.category(char) == "Cc" else char for char in url)

    def __init__(self, original_url: str):
        """
        Args:
            original_url: The original URL input

        Attributes:
            self.modified_url: The URL while being parsed by the formatter char by char
            self.original_url: The original URL as it was inputted
            self.url - The parsed URL and its parts (as a URLType object - see above)
            self.base: A pointer to the first char of the section being checked and validated
            self.output: The final URL output by the formatter
            self.inside_brackets = A flag to indicate the parser index is within brackets
            self.port = A flag to state that a port is found in the URL
            self.query = A flag to state that a query is found in the URL
            self.fragment = A flag to state that a fragment is found in the URL
            self.done = A flag to state that the parser is done and no more parsing is needed
        """

        self.modified_url = original_url
        self.original_url = original_url
        self.url = URLType(original_url)
        self.base = 0  # This attribute increases as the url is being parsed
        self.output = ""

        self.inside_brackets = 0
        self.opening_bracket = ""
        self.port = False
        self.query = False
        self.fragment = False
        self.done = False
        self.quoted = False

        if self.original_url:
            self.remove_leading_chars()

        else:
            raise URLError("Empty string given")

        if any(map(self.modified_url[:14].__contains__, ["//", "%3A", "%3a", "%2F", "%2f"])):
            # The URL seems to have a scheme indicated by presence of "//", "%3A" or "%2F"
            self.scheme_check()

        special_chars = ("/", "?", "#")  # Any one of these states the end of the host / authority part in a URL
        # Find the earliest occurrence of any special character
        host_end_position = min(
            (self.modified_url[self.base :].index(char) for char in special_chars if char in self.modified_url[self.base :]),
            default=-1,
        )

        try:
            if "@" in self.modified_url[:host_end_position]:
                # Checks if url has '@' sign in its authority part

                self.user_info_check()

        except ValueError:
            # No '@' in url at all
            pass

        self.host_check()

        if not self.done and self.port:
            self.port_check()

        if not self.done:
            self.path_check()

        if not self.done and self.query:
            self.query_check()

        if not self.done and self.fragment:
            self.fragment_check()

        # Decode exactly once. Repeated decoding is lossy: "%2520" is the correct encoding of the
        # literal text "%20", but decoding twice turns it into a space, and "%252541" becomes "A" --
        # inventing characters that were never in the URL. One pass is what the standard defines.
        # Control characters are re-encoded so a single URL can never be split across lines.
        self.output = self._repercent_control_chars(urllib.parse.unquote(self.output))

        self.output = self.output.replace(" ", "%20")

    def __str__(self):
        return f"{self.output}"

    def __repr__(self):
        return f"{self.output}"

    def scheme_check(self):
        """
        Parses and validates the scheme part of the URL, accepts ascii and "+", "-", "." according to standard.
        """

        index = self.base
        scheme = ""

        while index < len(self.modified_url) and (
            self.modified_url[index].isascii() or self.modified_url[index] in ("+", "-", ".")
        ):
            char = self.modified_url[index]
            if char in self.sub_delims:
                raise URLError(f"Invalid character {char} at position {index}")

            elif char == "%" or char == ":" or char == "/":
                # The colon or the slash might appear in their hex code

                if char == "%":
                    # If % is present in the scheme it must be followed by "3A" or by "2F"

                    hex_encode = self.modified_url[index + 1 : index + 3].upper()

                    if hex_encode == "3A":
                        self.output += ":"
                        index += 3
                        self.quoted = True

                    elif hex_encode == "2F":
                        self.output += "/"
                        index += 3
                        self.quoted = True

                    else:
                        raise URLError(f"Invalid character {char} at position {index}")

                if char == ":":
                    self.output += char
                    index += 1

                if char == "/":
                    self.output += char
                    index += 1

                else:
                    self.url.scheme = scheme
                    self.output += self.modified_url[index : index + 2]
                    self.base = index + 2

                    if self.base == len(self.modified_url):
                        raise URLError("Only scheme provided")

                    return

            elif index == len(self.modified_url) - 1:
                # Reached end of url and no ":" found (like "foo//")

                raise URLError("Invalid scheme")

            else:
                # base is not incremented as it was incremented by 2 before
                self.output += char
                scheme += char
                index += 1

    def user_info_check(self):
        """
        Parses and validates the user_info part of the URL. Will only accept a username, password isn't allowed.
        """

        index = self.base
        user_info = ""

        if self.modified_url[index] == "@":
            raise URLError(f"Invalid character {self.modified_url[index]} at position {index}")

        else:
            while self.modified_url[index] not in ("@", "/", "?", "#", "[", "]"):
                self.output += self.modified_url[index]
                user_info += self.modified_url[index]
                index += 1

            if self.modified_url[index] == "@":
                self.output += self.modified_url[index]
                self.url.user_info = user_info
                self.base = index + 1
                return

            else:
                raise URLError(f"Invalid character {self.modified_url[index]} at position {index}")

    def host_check(self):
        """
        Parses and validates the host part of the URL. The domain must be valid, either a domain, IPv4 or an
        IPv6 with square brackets.
        """

        index = self.base
        host: Any = ""
        is_ip = False
        numerical_ip = False

        while index < len(self.modified_url) and self.modified_url[index] not in ("/", "?", "#"):
            if self.modified_url[index] in self.sub_delims:
                if self.modified_url[index] in self.brackets:
                    # Just a small trick to stop the parsing if a bracket is found
                    index = len(self.modified_url)
                    self.check_done(index)

                else:
                    raise URLError(f"Invalid character {self.modified_url[index]} at position {index}")

            elif self.modified_url[index] == "%" and not self.hex_check(index):
                raise URLError(f"Invalid character {self.modified_url[index]} at position {index}")

            elif self.modified_url[index] == ":" and self.inside_brackets == 0:
                # ":" are only allowed if host is ipv6 in which case inside_brackets equals True
                if index == len(self.modified_url) - 1:
                    raise URLError(f"Invalid character {self.modified_url[index]} at position {index}")

                elif index <= 4:
                    # This might be an IPv6 with no scheme
                    self.inside_brackets += 1
                    self.output = f"[{self.output}"  # Reading the bracket that was removed by the cleaner

                else:
                    self.port = True
                    self.output += self.modified_url[index]
                    index += 1
                    self.base = index
                    self.url.hostname = host
                    return  # Going back to main to handle port part

            elif self.modified_url[index] == "[":
                if self.inside_brackets == 0 and index == self.base:
                    # if index==base we're at the first char of the host in which "[" is ok
                    self.output += self.modified_url[index]
                    index += 1
                    self.inside_brackets += 1

                else:
                    raise URLError(f"Invalid character {self.modified_url[index]} at position {index}")

            elif self.modified_url[index] == "]":
                if self.inside_brackets == 0:
                    if self.check_domain(host) and all(char in self.brackets for char in self.modified_url[index:]):
                        # Domain is valid with trailing "]" and brackets, the formatter will remove the extra chars
                        self.done = True
                        return

                    else:
                        raise URLError(f"Invalid character {self.modified_url[index]} at position {index}")

                else:
                    try:
                        ip = ipaddress.ip_address(host)
                        is_ip = True

                    except ValueError:
                        raise URLError(f"Only IPv6 is allowed within square brackets, not {host}")

                    if self.inside_brackets != 0 and ip.version == 6:
                        self.output += self.modified_url[index]
                        index += 1
                        self.inside_brackets -= 1
                        break

                    raise URLError(f"Only IPv6 is allowed within square brackets, not {host}")

            else:
                self.output += self.modified_url[index]
                host += self.modified_url[index]
                index += 1

        if not is_ip and not re.search(r"(?i)[^0-9a-fx.]", host):
            try:
                parsed_ip = parse_mixed_ip(host)
                numerical_ip = True

            except ValueError:
                parsed_ip = host

        else:
            parsed_ip = host

        try:
            ip = ipaddress.ip_address(parsed_ip)

            if ip.version == 6 and not self.output.endswith("]"):
                self.output = f"{self.output}]"  # Adding a closing square bracket for IPv6

        except ValueError:
            self.check_domain(host)

        if numerical_ip:
            self.url.hostname = ip.exploded
            self.output = self.output.replace(host, ip.exploded)
        self.url.hostname = str(parsed_ip)

        self.check_done(index)

    def port_check(self):
        """
        Parses and validates the port part of the URL, accepts only digits. Index is starting after ":"
        """

        index = self.base
        port = ""

        while index < len(self.modified_url) and self.modified_url[index] not in ("/", "?", "#"):
            if self.modified_url[index].isdigit():
                self.output += self.modified_url[index]
                port += self.modified_url[index]
                index += 1

            else:
                raise URLError(f"Invalid character {self.modified_url[index]} at position {index}")

        self.url.port = port

        self.check_done(index)

    def path_check(self):
        """
        Parses and validates the path part of the URL.
        """

        index = self.base
        path = ""

        while index < len(self.modified_url) and self.modified_url[index] not in ("?", "#"):
            index, char = self.check_valid_character(index)
            path += char

        if self.check_done(index):
            path, self.inside_brackets = remove_trailing_bracket_and_redundant_characters_from_part(path, self.inside_brackets)
            self.url.path = path
            self.output += path
            return

        if self.modified_url[index] == "?":
            self.query = True

        elif self.modified_url[index] == "#":
            self.fragment = True

        self.output += path

        # Add forward slash before query or fragment if path is empty and output doesn't end with /
        if not path and not self.output.endswith("/") and self.modified_url[index] in ("?", "#"):
            self.output += "/"

        self.output += self.modified_url[index]
        index += 1
        self.base = index
        self.url.path = path

    def query_check(self):
        """
        Parses and validates the query part of the URL. The query starts after a "?".
        """
        index = self.base
        query = ""

        while index < len(self.modified_url) and self.modified_url[index] != "#":
            index, char = self.check_valid_character(index)
            query += char

        query, self.inside_brackets = remove_trailing_bracket_and_redundant_characters_from_part(query, self.inside_brackets)

        self.url.query = query
        self.output += query

        if self.check_done(index):
            return

        elif self.modified_url[index] == "#":
            self.output += self.modified_url[index]
            index += 1
            self.base = index
            self.fragment = True

    def fragment_check(self):
        """
        Parses and validates the fragment part of the URL, will not allow gen and sub delims unless encoded
        """

        index = self.base
        fragment = ""

        while index < len(self.modified_url):
            index, char = self.check_valid_character(index)
            fragment += char

        fragment, self.inside_brackets = remove_trailing_bracket_and_redundant_characters_from_part(
            fragment, self.inside_brackets
        )

        self.url.fragment = fragment
        self.output += fragment

    def check_valid_character(self, index: int) -> tuple[int, str]:
        """
        Checks the validity of a character passed by the main formatter

        Args:
            index: the index of the character within the URL

        Returns:
            returns the new index after incrementation and the part of the URL that was checked

        """

        part = ""
        char = self.modified_url[index]

        if char == "%":
            if not self.hex_check(index):
                raise URLError(f"Invalid character {char} at position {index}")

            else:
                part += char
                index += 1

        elif char in self.brackets:
            # char is a type of bracket or quotation mark

            if index == len(self.modified_url) - 1 and self.inside_brackets == 0:
                # Edge case of a bracket or quote at the end of the URL but not part of it
                return len(self.modified_url), part

            elif self.inside_brackets != 0 and char == self.bracket_pairs.get(self.opening_bracket, ""):
                # If the char is a closing bracket check that it matches the opening one.
                self.inside_brackets -= 1
                part += char
                index += 1

            elif char in self.bracket_pairs:
                # If the char is an opening bracket set `inside_brackets` flag to True
                self.inside_brackets += 1
                self.opening_bracket = char
                part += char
                index += 1

            else:
                # The char is a closing bracket but there was no opening one.
                return len(self.modified_url), part

        elif char == "\\":
            # Edge case of the url ending with an escape char
            return len(self.modified_url), part

        elif char == " ":
            # A space is not a valid URL character, encode it to %20 instead of failing
            part += "%20"
            index += 1

        elif not char.isalnum() and not self.check_codepoint_validity(char):
            raise URLError(f"Invalid character {self.modified_url[index]} at position {index}")

        else:
            part += char
            index += 1

        return index, part

    @staticmethod
    def check_codepoint_validity(char: str) -> bool:
        """
        Checks if a character from the URL is a valid code point, see
        https://infra.spec.whatwg.org/#code-points for more information.  # disable-secrets-detection

        Args:
            char (str): A character derived from the URL

        Returns:
            bool: Is the character a valid code point.
        """
        url_code_points = ("!", "$", "&", '"', "(", ")", "*", "+", ",", "-", ".", "/", ":", ";", "=", "?", "@", "_", "~")
        unicode_code_points = {"start": "\u00a0", "end": "\U0010fffd"}
        surrogate_characters = {"start": "\ud800", "end": "\udfff"}
        non_characters = {"start": "\ufdd0", "end": "\ufdef"}

        if surrogate_characters["start"] <= char <= surrogate_characters["end"]:
            return False

        elif non_characters["start"] <= char <= non_characters["end"]:
            return False

        elif char in url_code_points:
            return True

        return unicode_code_points["start"] <= char <= unicode_code_points["end"]

    def check_domain(self, host: str) -> bool:
        """
        Checks if the domain is a valid domain (has at least 1 dot and a tld >= 2)

        Args:
            host: The host string as extracted by the formatter

        Returns:
            True if the domain is valid

        Raises:
            URLError if the domain is invalid
        """

        if host.endswith("."):
            host = host.rstrip(".")

        if host.count(".") < 1:
            raise URLError(f"Invalid domain {host}")

        elif len(host.split(".")[-1]) < 2:
            raise URLError(f"Invalid tld for {host}")

        elif not self.no_fetch_extract(host).suffix:
            raise URLError(f"Invalid tld for {host}")

        else:
            return True

    def hex_check(self, index: int) -> bool:
        """
        Checks the next two chars in the url are hex digits

        Args:
            index: points to the position of the % character, used as a pointer to chars.

        Returns:
            True if %xx is a valid hexadecimal code.

        Raises:
            ValueError if the chars after % are invalid
        """

        try:
            int(self.modified_url[index + 1 : index + 3], 16)
            return True

        except ValueError:
            return False

    def check_done(self, index: int) -> bool:
        """
        Checks if the validator already went over the URL and nothing is left to check.

        Args:
            index: The current index of the pointer

        Returns:
            True if the entire URL has been verified False if not.
        """

        if index == len(self.modified_url):
            # End of inputted url, no need to test further
            self.done = True
            return True

        elif self.modified_url[index] == "/":
            self.output += self.modified_url[index]
            index += 1

        self.base = index
        return False

    def remove_leading_chars(self):
        """
        Will remove all leading chars of the following ("\"", "'", "[", "]", "{", "}", "(", ")", ",")
        from the URL.
        """

        beginning = 0
        end = -1

        in_brackets = True

        while in_brackets:
            try:
                if self.bracket_pairs[self.modified_url[beginning]] == self.modified_url[end]:
                    beginning += 1
                    end -= 1

                else:
                    in_brackets = False

            except KeyError:
                in_brackets = False

        while self.modified_url[beginning] in self.brackets:
            beginning += 1

        if end == -1:
            self.modified_url = self.modified_url[beginning:]

        else:
            self.modified_url = self.modified_url[beginning : end + 1]


class ProofPointFormatter:
    ud_pattern = re.compile(r"https://urldefense(?:\.proofpoint)?\.(com|us)/(v[0-9])/")
    v3_pattern = re.compile(r"v3/__(?P<url>.+?)__;(?P<enc_bytes>.*?)!")
    v3_token_pattern = re.compile(r"\*(\*.)?")
    v3_single_slash = re.compile(r"^([a-z0-9+.-]+:/)([^/].+)", re.IGNORECASE)
    v3_run_mapping: dict[Any, Any] = {}

    def __init__(self, url):
        self.url = url
        run_values = string.ascii_uppercase + string.ascii_lowercase + string.digits + "-" + "_"
        run_length = 2
        for value in run_values:
            self.v3_run_mapping[value] = run_length
            run_length += 1

    def decode_v3(self):
        def replace_token(token):
            if token == "*":
                character = self.dec_bytes[self.current_marker]
                self.current_marker += 1
                return character
            if token.startswith("**"):
                run_length = self.v3_run_mapping[token[-1]]
                run = self.dec_bytes[self.current_marker : self.current_marker + run_length]
                self.current_marker += run_length
                return run
            return ""

        def substitute_tokens(text, start_pos=0):
            match = self.v3_token_pattern.search(text, start_pos)
            if match:
                start = text[start_pos : match.start()]
                built_string = start
                token = text[match.start() : match.end()]
                built_string += replace_token(token)
                built_string += substitute_tokens(text, match.end())
                return built_string
            else:
                return text[start_pos : len(text)]

        match = self.ud_pattern.search(self.url)
        if match and match.group(2) == "v3":
            match = self.v3_pattern.search(self.url)
            if match:
                url = match.group("url")
                singleSlash = self.v3_single_slash.findall(url)
                if singleSlash and len(singleSlash[0]) == 2:
                    url = singleSlash[0][0] + "/" + singleSlash[0][1]
                encoded_url = urllib.parse.unquote(url)
                enc_bytes = match.group("enc_bytes")
                enc_bytes += "=="
                self.dec_bytes = (urlsafe_b64decode(enc_bytes)).decode("utf-8")
                self.current_marker = 0
                return substitute_tokens(encoded_url)

            else:
                raise ValueError("Error parsing URL")
        else:
            raise ValueError("Unrecognized v3 version in: ", self.url)


class URLFormatter:
    # URL Security Wrappers
    ATP_regex = re.compile(".*?[.]safelinks[.]protection[.](?:outlook|office365)[.](?:com|us)/.*?[?]url=(.*?)&", re.I)
    fireeye_regex = re.compile(".*?fireeye[.]com.*?&u=(.*)", re.I)
    proofpoint_regex = re.compile(
        "(?i)(?:proofpoint.com/v[1-2]/(?:url[?]u=)?(.+?)(?:&amp|&d|$)|"
        "https?(?::|%3A)//urldefense[.]\\w{2,3}/v3/__(.+?)(?:__;|$))"
    )
    trendmicro_regex = re.compile(
        ".*?trendmicro[.]com(?::443)?/wis/clicktime/.*?/?url==3d(.*?)&",  # disable-secrets-detection
        re.I,
    )

    # Scheme slash fixer
    scheme_fix = re.compile("https?(:[/|\\\\]*)")

    def __init__(self, original_url):
        """
        Main class for formatting a URL

        Args:
            original_url: The original URL in lower case

        Raises:
            URLError if an exception occurs
        """

        self.original_url = original_url
        self.output = ""

        url = self.correct_and_refang_url(self.original_url)
        url = self.strip_wrappers(url)
        url = self.correct_and_refang_url(url)

        try:
            self.output = URLCheck(url).output

        except URLError:
            raise

    def __repr__(self):
        return f"{self.output}"

    def __str__(self):
        return f"{self.output}"

    @staticmethod
    def strip_wrappers(url: str) -> str:
        """
        Allows for stripping of multiple safety wrappers of URLs

        Args:
            url: The original wrapped URL

        Returns:
            The URL without wrappers
        """

        wrapper = True

        while wrapper:
            # Will strip multiple wrapped URLs, wrappers are finite the loop will stop once all wrappers were removed

            if "%3A" in url[:8].upper():
                # If scheme has %3A URL is probably quoted and should be unquoted
                url = urllib.parse.unquote(url)

            if URLFormatter.fireeye_regex.match(url):
                url = URLFormatter.fireeye_regex.findall(url)[0]

            elif URLFormatter.trendmicro_regex.match(url):
                url = URLFormatter.trendmicro_regex.findall(url)[0]

            elif URLFormatter.ATP_regex.match(url):
                url = URLFormatter.ATP_regex.findall(url)[0]

            elif URLFormatter.proofpoint_regex.findall(url):
                url = URLFormatter.extract_url_proofpoint(URLFormatter.proofpoint_regex.findall(url)[0], url)

            else:
                wrapper = False

        return url

    @staticmethod
    def extract_url_proofpoint(url: str, original_url: str) -> str:
        """
        Extracts the domain from the Proofpoint wrappers using a regex

        Args:
            url: The proofpoint wrapped URL

        Returns:
            Unquoted extracted URL as a string
        """

        if url[0]:
            # Proofpoint v1 and v2
            return urllib.parse.unquote(url[0].replace("-", "%").replace("_", "/"))

        else:
            # Proofpoint v3
            try:
                result = ProofPointFormatter(original_url).decode_v3()
                return result
            except Exception:
                return urllib.parse.unquote(url[1])

    @staticmethod
    def correct_and_refang_url(url: str) -> str:
        """
        Refangs URL and corrects its scheme

        Args:
            url: The original URL

        Returns:
            Refnaged corrected URL
        """

        schemas = re.compile("(meow|hxxp)", re.IGNORECASE)
        url = url.replace("[.]", ".")
        url = url.replace("[:]", ":")
        url = url.replace("%2F", "/").replace("%2f", "/")

        lower_url = url.lower()
        if lower_url.startswith(("hxxp", "meow")):
            url = re.sub(schemas, "http", url, count=1)

        def fix_scheme(match: Match) -> str:
            return re.sub(":(\\\\|/)*", "://", match.group(0))

        return URLFormatter.scheme_fix.sub(fix_scheme, url)


def _is_valid_cidr(cidr: str) -> bool:
    """
    Will check if "url" is a valid CIDR in order to ignore it
    Args:
        cidr: the suspected input

    Returns:
        True if inout is a valid CIDR

    """
    if not cidr[-1].isdigit():  # precaution incase the regex caught an extra char by mistake
        cidr = cidr[:-1]

    try:
        # strict=False so CIDRs with host bits set (e.g. 10.0.0.1/15) are also treated as CIDRs and not as URLs
        ipaddress.ip_network(cidr, strict=False)
        return True
    except ValueError:
        return False


def format_urls(raw_urls: list[str]) -> list[str]:
    formatted_urls: List[str] = []

    for url in raw_urls:
        formatted_url = ""

        if _is_valid_cidr(url):
            # If input is a valid CIDR formatter will ignore it to let it become a CIDR
            formatted_urls.append("")
            continue

        try:
            formatted_url = URLFormatter(url).output

        except URLError:
            demisto.debug(traceback.format_exc())

        except Exception:
            demisto.debug(traceback.format_exc())

        finally:
            formatted_urls.append(formatted_url)
    return formatted_urls


def parse_mixed_ip(ip_str: str) -> int:
    """
    Parse a mixed format IP address string and return an IPv4 or IPv6 address object.

    This function can handle IP addresses in various formats including decimal, octal, and hexadecimal notations.
    It converts the mixed format IP to a standard decimal IP and then creates an appropriate IP address object.

    Args:
        ip_str (str): A string representing an IP address in mixed format.

    Returns:
        int: An IPv4 in integer format.

    Raises:
        ValueError: If the resulting IP address is invalid.
    """

    def convert_octal_to_decimal(octet: str) -> int:
        """Convert octal string to decimal."""
        return int(octet, 8)

    def convert_hex_to_decimal(octet: str) -> int:
        """Convert hexadecimal string to decimal."""
        return int(octet, 16)

    def convert_decimal(octet: str) -> int:
        """Convert decimal string to integer."""
        return int(octet)

    def convert_octet(octet: str) -> int:
        """Convert a single octet to decimal if it is in octal, hex, or decimal format."""
        if octet.startswith(("0x", "0X")):
            # Hexadecimal
            return convert_hex_to_decimal(octet)

        elif octet.startswith("0") and len(octet) > 1:
            # Assuming octal if it starts with '0' but more than one digit
            return convert_octal_to_decimal(octet)

        else:
            # Decimal
            return convert_decimal(octet)

    numerical_ip: int = 0

    # Split the IP address into octets
    octets: list[str] = ip_str.split(".")

    # Convert each octet to decimal
    decimal_octets: list[int] = [convert_octet(octet) for octet in octets]

    for index, octet in enumerate(decimal_octets, start=1):
        if octet <= 255:
            numerical_ip += octet << (32 - (index * 8))
        else:
            numerical_ip += octet

    if numerical_ip > 4294967295:
        # Maximum value for IPv4 address
        raise ValueError("Invalid IP address format")

    return numerical_ip


def remove_trailing_bracket_and_redundant_characters_from_part(part: str, inside_brackets: int) -> tuple[str, int]:
    """
    Removes trailing bracket and redundant characters from a part of a URL.
    """
    if part.endswith(",") and inside_brackets:
        # This Fixes the edge case of catching a separator comma in a part when extracting from a list.
        part = part[:-2]  # We remove the last 2 chars which are a comma and a quote or a bracket.
        inside_brackets -= 1

    elif part.endswith(("'", '"')) and inside_brackets:
        # This Fixes the edge case of catching a redundant single or double quote in a part when extracting from a list.
        part = part[:-1]  # We remove the last char, which is a quote.
        inside_brackets -= 1

    return part, inside_brackets
