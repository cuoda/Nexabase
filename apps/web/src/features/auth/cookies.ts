type ParsedCookie = {
  name: string;
  value: string
  options: {
    path: string;
    maxAge?: number;
    httpOnly: boolean;
    secure: boolean
    sameSite: 'strict' | 'lax' | 'none';
  }
}

export function parseSetCookieHeader( setCookie: string ): ParsedCookie {
  const parts = setCookie.split( ';' ).map( ( part ) => part.trim() );
  const [ nameValue, ...attributes ] = parts

  const separatorIndex = nameValue.indexOf( '=' );
  const name = nameValue.slice( 0, separatorIndex );
  const value = nameValue.slice( separatorIndex + 1 );

  const options: ParsedCookie['options'] = {
    path: '/',
    httpOnly: false,
    secure: false,
    sameSite: 'lax'
  }

  for ( const attribute of attributes ) {
    const separator = attribute.indexOf( '=' );
    const key = (
      separator === - 1 ? attribute : attribute.slice( 0, separator )
    ).toLowerCase();
    const val = separator === - 1 ? '' : attribute.slice( separator + 1 )


    switch ( key ) {
      case 'path':
        options.path = val;
        break;
      case 'max-age':
        options.maxAge = Number.parseInt( val, 10 );
        break
      case 'httponly':
        options.httpOnly = true;
        break;
      case 'secure':
        options.secure = true;
        break;
      case 'samesite':
        options.sameSite = val.toLowerCase() as ParsedCookie['options']['sameSite'];
        break;
    }
  }
  return { name, value, options };
}